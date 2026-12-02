"""Import the companion Vulnerability Scanner's console report as review data."""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from urllib.parse import urlsplit

from django.shortcuts import get_object_or_404
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework import serializers, status
from rest_framework.exceptions import APIException, ParseError
from rest_framework.parsers import BaseParser
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import ScannerReport
from .permissions import AnalystPermission

MAX_REPORT_BYTES = 32 * 1024
MAX_FINDINGS = 100
HEADER = re.compile(r'SCAN REPORT\s+—\s+(\S+)')
TIMESTAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}')
FINDING = re.compile(r'\[[+!✗?]\] ([A-Z][A-Z0-9_-]{0,15}): (.+) \((High|Medium|Low|None)\)')
SUMMARY = re.compile(r'Summary - High: ([0-9]{1,3})\s+Medium: ([0-9]{1,3})\s+Low: ([0-9]{1,3})')
DIVIDER = '=' * 55
SUMMARY_DIVIDER = '-' * 55


class ReportTooLarge(APIException):
    status_code = status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
    default_detail = 'The scanner report must be no larger than 32 KiB.'
    default_code = 'report_too_large'


class ScannerReportParser(BaseParser):
    media_type = 'text/plain'

    def parse(self, stream, media_type=None, parser_context=None):
        raw = stream.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            raise ReportTooLarge()
        try:
            return raw.decode('utf-8-sig')
        except UnicodeDecodeError as error:
            raise ParseError('Use a UTF-8 scanner report.') from error


def report_origin(raw_target):
    try:
        target = urlsplit(raw_target)
        host, port = target.hostname, target.port
    except ValueError:
        raise ParseError('The report target must be an HTTP or HTTPS URL.') from None
    if target.scheme not in {'http', 'https'} or not host or any(ord(char) < 33 for char in raw_target):
        raise ParseError('The report target must be an HTTP or HTTPS URL.')
    authority = f'[{host}]' if ':' in host else host
    if port is not None:
        authority = f'{authority}:{port}'
    origin = f'{target.scheme}://{authority}'
    if len(origin) > 255:
        raise ParseError('The report target is too long.')
    return origin


def read_report(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    headers = [(index, match) for index, line in enumerate(lines) if (match := HEADER.fullmatch(line))]
    if len(headers) != 1:
        raise ParseError('Paste one complete report from the SCAN REPORT heading through the summary.')
    index, header = headers[0]
    report_lines = lines[index:]
    if len(report_lines) < 7 or report_lines[2] != DIVIDER:
        raise ParseError('The scanner report header or summary is incomplete.')
    reported_at = report_lines[1]
    try:
        if not TIMESTAMP.fullmatch(reported_at):
            raise ValueError
        datetime.fromisoformat(reported_at)
    except ValueError:
        raise ParseError('The scanner report timestamp is invalid.') from None
    try:
        summary_index = report_lines.index(SUMMARY_DIVIDER, 3)
    except ValueError:
        raise ParseError('The scanner report summary is missing.') from None
    footer = report_lines[summary_index + 1:summary_index + 3]
    summary = SUMMARY.fullmatch(footer[0]) if len(footer) == 2 and footer[1] == DIVIDER else None
    if not summary:
        raise ParseError('The scanner report summary is incomplete.')

    finding_lines = report_lines[3:summary_index]
    if not finding_lines:
        raise ParseError('The scanner report finding section is missing.')
    if len(finding_lines) > MAX_FINDINGS:
        raise ParseError('The scanner report may contain at most 100 findings.')
    findings = []
    if finding_lines != ['No issues found']:
        for line in finding_lines:
            match = FINDING.fullmatch(line)
            if not match or len(match[2]) > 500 or '\x00' in match[2]:
                raise ParseError('A scanner finding is malformed or too long.')
            tag, message, severity = match.groups()
            findings.append({'tag': tag, 'message': message, 'severity': severity.lower()})
    counts = Counter(finding['severity'] for finding in findings)
    if [counts['high'], counts['medium'], counts['low']] != list(map(int, summary.groups())):
        raise ParseError('The scanner report summary does not match its findings.')
    return {'target': report_origin(header[1]), 'reported_at': reported_at, 'findings': findings}


class ScannerReportSummary(serializers.ModelSerializer):
    imported_by = serializers.CharField(source='imported_by.username')

    class Meta:
        model = ScannerReport
        fields = ['id', 'target', 'reported_at', 'imported_at', 'imported_by', 'finding_count']


class ScannerReportDetail(ScannerReportSummary):
    class Meta(ScannerReportSummary.Meta):
        fields = [*ScannerReportSummary.Meta.fields, 'findings']


@method_decorator(never_cache, name='dispatch')
class ScannerReportsView(APIView):
    permission_classes = [AnalystPermission]
    parser_classes = [ScannerReportParser]

    def get(self, request):
        reports = ScannerReport.objects.select_related('imported_by').defer('findings')[:25]
        return Response(ScannerReportSummary(reports, many=True).data)

    def post(self, request):
        parsed = read_report(request.data or '')
        fingerprint = hashlib.sha256(json.dumps(parsed, sort_keys=True).encode()).hexdigest()
        report, created = ScannerReport.objects.get_or_create(fingerprint=fingerprint, defaults={
            **parsed, 'imported_by': request.user, 'finding_count': len(parsed['findings']),
        })
        status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
        return Response(ScannerReportDetail(report).data, status=status_code)


@method_decorator(never_cache, name='dispatch')
class ScannerReportView(APIView):
    permission_classes = [AnalystPermission]

    def get(self, request, pk):
        report = get_object_or_404(ScannerReport.objects.select_related('imported_by'), pk=pk)
        return Response(ScannerReportDetail(report).data)
