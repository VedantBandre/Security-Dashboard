"""Attach immutable tool results to an investigation with private provenance."""
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework import serializers, status
from rest_framework.parsers import JSONParser
from rest_framework.response import Response
from rest_framework.views import APIView

from .accounts import StrictInput
from .models import (
    FirewallPolicySnapshot,
    Investigation,
    InvestigationEvidence,
    ScannerReport,
)
from .permissions import AnalystPermission
from .scanner_reports import MAX_FINDINGS

SCANNER_FINDING = 'scanner_finding'
FIREWALL_COMPARISON = 'firewall_comparison'
MAX_CASE_EVIDENCE = 50
MAX_ID = 2**63 - 1
SOURCE_FIELDS = {
    SCANNER_FINDING: {'report_id', 'finding_index'},
    FIREWALL_COMPARISON: {'before_id', 'after_id'},
}


class EvidenceInput(StrictInput):
    type = serializers.ChoiceField(choices=[SCANNER_FINDING, FIREWALL_COMPARISON])
    report_id = serializers.IntegerField(min_value=1, max_value=MAX_ID, required=False)
    finding_index = serializers.IntegerField(min_value=0, max_value=MAX_FINDINGS - 1, required=False)
    before_id = serializers.IntegerField(min_value=1, max_value=MAX_ID, required=False)
    after_id = serializers.IntegerField(min_value=1, max_value=MAX_ID, required=False)
    note = serializers.CharField(max_length=1000, allow_blank=True, required=False, default='')

    def validate(self, data):
        if set(data).difference({'type', 'note'}) != SOURCE_FIELDS[data['type']]:
            raise serializers.ValidationError('Include the source fields for the selected evidence type.')
        return data


def evidence_source(data):
    if data['type'] == SCANNER_FINDING:
        report = get_object_or_404(ScannerReport, pk=data['report_id'])
        index = data['finding_index']
        if index >= len(report.findings):
            raise serializers.ValidationError({'finding_index': 'This finding is outside the selected report.'})
        return {'scanner_report': report, 'scanner_finding_index': index}

    snapshots = FirewallPolicySnapshot.objects.only('id', 'policy', 'version')
    before = get_object_or_404(snapshots, pk=data['before_id'])
    after = get_object_or_404(snapshots, pk=data['after_id'])
    if before.pk == after.pk or before.policy != after.policy:
        raise serializers.ValidationError('Choose two different versions of the same policy.')
    return {'policy_before': before, 'policy_after': after}


class EvidenceSerializer(serializers.ModelSerializer):
    attached_by = serializers.CharField(source='attached_by.username')
    source = serializers.SerializerMethodField()

    class Meta:
        model = InvestigationEvidence
        fields = ['id', 'attached_by', 'attached_at', 'note', 'source']

    def get_source(self, item):
        if item.scanner_report_id is not None:
            report = item.scanner_report
            return {
                'type': SCANNER_FINDING, 'report_id': report.pk, 'target': report.target,
                'reported_at': report.reported_at, 'finding_index': item.scanner_finding_index,
                'finding': report.findings[item.scanner_finding_index],
            }
        return {
            'type': FIREWALL_COMPARISON, 'policy': item.policy_before.policy,
            'before_id': item.policy_before_id, 'before_version': item.policy_before.version,
            'after_id': item.policy_after_id, 'after_version': item.policy_after.version,
        }


@method_decorator(never_cache, name='dispatch')
class InvestigationEvidenceView(APIView):
    permission_classes = [AnalystPermission]
    parser_classes = [JSONParser]

    def get(self, request, pk):
        case = get_object_or_404(Investigation, pk=pk)
        items = case.linked_evidence.select_related('attached_by', 'scanner_report', 'policy_before', 'policy_after')
        items = items.defer('policy_before__rules', 'policy_before__acls', 'policy_after__rules', 'policy_after__acls')
        return Response(EvidenceSerializer(items, many=True).data)

    @transaction.atomic
    def post(self, request, pk):
        serializer = EvidenceInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        case = get_object_or_404(Investigation.objects.select_for_update(), pk=pk)
        lookup = evidence_source(data)
        existing = case.linked_evidence.filter(**lookup).first()
        if existing:
            if existing.note != data['note']:
                return Response({'detail': 'This evidence is already attached. Use Analyst notes for additional context.'},
                                status=status.HTTP_409_CONFLICT)
            return Response(EvidenceSerializer(existing).data)
        if case.linked_evidence.count() >= MAX_CASE_EVIDENCE:
            raise serializers.ValidationError(f'Each case can have up to {MAX_CASE_EVIDENCE} evidence links.')
        item = case.linked_evidence.create(**lookup, attached_by=request.user, note=data['note'])
        return Response(EvidenceSerializer(item).data, status=status.HTTP_201_CREATED)
