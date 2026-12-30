"""Import and compare exported firewall policies as immutable review records."""
from io import BytesIO

from django.shortcuts import get_object_or_404
from django.utils.dateparse import parse_datetime
from django.utils.decorators import method_decorator
from django.utils.timezone import is_aware
from django.views.decorators.cache import never_cache
from rest_framework import serializers, status
from rest_framework.exceptions import APIException, ParseError
from rest_framework.parsers import JSONParser
from rest_framework.response import Response
from rest_framework.views import APIView

from .accounts import StrictInput
from .models import FirewallPolicySnapshot
from .permissions import AnalystPermission

MAX_SNAPSHOT_BYTES = 64 * 1024
IDENTIFIER = r'\A[A-Za-z0-9][A-Za-z0-9_.-]*\Z'
CONDITION = r'\A!?[A-Za-z0-9][A-Za-z0-9_.-]*\Z'
SNAPSHOT_FIELDS = ('policy', 'version', 'exported_at', 'rules', 'acls')


class SnapshotTooLarge(APIException):
    status_code = status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
    default_detail = 'The policy snapshot must be no larger than 64 KiB.'
    default_code = 'snapshot_too_large'


class SnapshotParser(JSONParser):
    def parse(self, stream, media_type=None, parser_context=None):
        raw = stream.read(MAX_SNAPSHOT_BYTES + 1)
        if len(raw) > MAX_SNAPSHOT_BYTES:
            raise SnapshotTooLarge()
        try:
            return super().parse(BytesIO(raw), media_type, parser_context)
        except RecursionError as error:
            raise ParseError('The snapshot JSON is nested too deeply.') from error


class RuleInput(StrictInput):
    id = serializers.RegexField(IDENTIFIER, max_length=64)
    action = serializers.ChoiceField(choices=('allow', 'deny'))
    conditions = serializers.ListField(
        child=serializers.RegexField(CONDITION, max_length=65), min_length=1, max_length=16,
    )


class AclInput(StrictInput):
    name = serializers.RegexField(IDENTIFIER, max_length=64)
    type = serializers.RegexField(IDENTIFIER, max_length=32)
    entries = serializers.ListField(child=serializers.CharField(max_length=128), max_length=250)

    def validate_entries(self, entries):
        if any(any(ord(character) < 32 or ord(character) == 127 for character in entry) for entry in entries):
            raise serializers.ValidationError('ACL entries must be single-line text.')
        return sorted(set(entries))


class SnapshotInput(StrictInput):
    schema_version = serializers.IntegerField(min_value=1, max_value=1)
    policy = serializers.RegexField(IDENTIFIER, max_length=64)
    version = serializers.RegexField(IDENTIFIER, max_length=64)
    exported_at = serializers.CharField(max_length=40)
    rules = RuleInput(many=True, min_length=1, max_length=100)
    acls = AclInput(many=True, max_length=50)

    def validate_exported_at(self, value):
        try:
            parsed = parse_datetime(value)
        except ValueError:
            parsed = None
        if parsed is None or not is_aware(parsed):
            raise serializers.ValidationError('Use an ISO 8601 timestamp with an explicit UTC offset.')
        return parsed

    def validate_rules(self, rules):
        if len({rule['id'] for rule in rules}) != len(rules):
            raise serializers.ValidationError('Rule IDs must be unique within a snapshot.')
        return rules

    def validate_acls(self, acls):
        if len({acl['name'] for acl in acls}) != len(acls):
            raise serializers.ValidationError('ACL names must be unique within a snapshot.')
        return sorted(acls, key=lambda acl: acl['name'])


class ComparisonInput(StrictInput):
    before = serializers.IntegerField(min_value=1, max_value=2**63 - 1)
    after = serializers.IntegerField(min_value=1, max_value=2**63 - 1)


class SnapshotSummary(serializers.ModelSerializer):
    imported_by = serializers.CharField(source='imported_by.username')

    class Meta:
        model = FirewallPolicySnapshot
        fields = ['id', 'policy', 'version', 'exported_at', 'imported_at', 'imported_by']


class SnapshotDetail(SnapshotSummary):
    schema_version = serializers.IntegerField(read_only=True, default=1)

    class Meta(SnapshotSummary.Meta):
        fields = [*SnapshotSummary.Meta.fields, 'rules', 'acls', 'schema_version']


def collection_changes(before, after, key):
    original = {item[key]: item for item in before}
    revised = {item[key]: item for item in after}
    return {
        'added': [item for name, item in revised.items() if name not in original],
        'removed': [item for name, item in original.items() if name not in revised],
        'modified': [{'before': original[name], 'after': item}
                     for name, item in revised.items() if name in original and original[name] != item],
    }


def policy_changes(before, after):
    rule_changes = collection_changes(before.rules, after.rules, 'id')
    before_ids = [rule['id'] for rule in before.rules]
    after_ids = [rule['id'] for rule in after.rules]
    shared = set(before_ids).intersection(after_ids)
    shared_before = [rule_id for rule_id in before_ids if rule_id in shared]
    shared_after = [rule_id for rule_id in after_ids if rule_id in shared]
    rule_changes['order_changed'] = shared_before != shared_after
    rule_changes['before_order'] = before_ids
    rule_changes['after_order'] = after_ids

    acl_changes = collection_changes(before.acls, after.acls, 'name')
    for pair in acl_changes['modified']:
        old, new = pair['before'], pair['after']
        pair['added_entries'] = sorted(set(new['entries']).difference(old['entries']))
        pair['removed_entries'] = sorted(set(old['entries']).difference(new['entries']))
    return {'rules': rule_changes, 'acls': acl_changes}


@method_decorator(never_cache, name='dispatch')
class FirewallSnapshotsView(APIView):
    permission_classes = [AnalystPermission]
    parser_classes = [SnapshotParser]

    def get(self, request):
        snapshots = FirewallPolicySnapshot.objects.select_related('imported_by').defer('rules', 'acls')[:25]
        return Response(SnapshotSummary(snapshots, many=True).data)

    def post(self, request):
        serializer = SnapshotInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        values = {key: serializer.validated_data[key] for key in SNAPSHOT_FIELDS}
        snapshot, created = FirewallPolicySnapshot.objects.get_or_create(
            policy=values['policy'], version=values['version'],
            defaults={**values, 'imported_by': request.user},
        )
        if not created and any(getattr(snapshot, key) != value for key, value in values.items()):
            return Response({'detail': 'This policy version already exists with different content. Use a new version.'},
                            status=status.HTTP_409_CONFLICT)
        code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
        return Response(SnapshotSummary(snapshot).data, status=code)


@method_decorator(never_cache, name='dispatch')
class FirewallSnapshotView(APIView):
    permission_classes = [AnalystPermission]

    def get(self, request, pk):
        snapshot = get_object_or_404(FirewallPolicySnapshot.objects.select_related('imported_by'), pk=pk)
        return Response(SnapshotDetail(snapshot).data)


@method_decorator(never_cache, name='dispatch')
class FirewallComparisonView(APIView):
    permission_classes = [AnalystPermission]

    def get(self, request):
        serializer = ComparisonInput(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        before_id, after_id = serializer.validated_data['before'], serializer.validated_data['after']
        snapshots = FirewallPolicySnapshot.objects.select_related('imported_by')
        before = get_object_or_404(snapshots, pk=before_id)
        after = get_object_or_404(snapshots, pk=after_id)
        if before_id == after_id or before.policy != after.policy:
            raise serializers.ValidationError({'detail': 'Choose two different versions of the same policy.'})
        return Response({'before': SnapshotSummary(before).data, 'after': SnapshotSummary(after).data,
                         **policy_changes(before, after)})
