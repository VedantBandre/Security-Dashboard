// Bundled fictional observations from desktop/fixtures/inventory and
// desktop/scripts/check_capture.py. No system journal or packet file is opened.
export const signIns = Array.from({ length: 11 }, (_, i) => ({
  id: 464 + i,
  time: '11:15:' + String(i * 5).padStart(2, '0'),
  success: ![0, 4, 8].includes(i),
}));

export const flows = [
  {
    id: 'CStockSync', time: '11:16:00.123456', protocol: 'TCP',
    from: '192.0.2.88:50124', to: '192.0.2.10:443',
    duration: '250 ms', sent: 250, received: 720, match: true,
    reason: 'The source IP matches the sign-ins. The responder maps to svc-stock-client on warehouse, and the connection started 10.123456 seconds after the alert.',
  },
  {
    id: 'CSharedNAT', time: '11:16:30.000000', protocol: 'UDP',
    from: '192.0.2.88:50125', to: '192.0.2.25:53',
    duration: '1 ms', sent: 40, received: 90, match: false,
    reason: 'The source IP matches, but the responder has no mapping to the inventory service. Other clients can share this source IP.',
  },
  {
    id: 'CLateSync', time: '11:20:50.000001', protocol: 'TCP',
    from: '192.0.2.88:50126', to: '192.0.2.10:443',
    match: false,
    reason: 'Both endpoints match, but the connection started one microsecond after the five-minute cutoff at 11:20:50 UTC.',
  },
];

export const capture = {
  id: 'inventory.pcapng',
  conversations: [
    { id: 'inventory-tcp', name: 'TCP · IPv4', from: '192.0.2.88:50124', to: '192.0.2.10:443', bytes: 76,
      reason: 'The first TCP packet matches both endpoints and the start time of CStockSync. These headers cannot identify the account.',
      packets: [{ number: 1, time: '11:16:00.123456' }, { number: 2, time: '11:16:01.123456' }] },
    { id: 'inventory-udp', name: 'UDP · IPv6', from: '[2001:db8::4]:50002', to: '[2001:db8::7]:123', bytes: 84,
      reason: 'Neither IPv6 address appears in the connection log. Timing alone cannot tie this conversation to the inventory service.',
      packets: [{ number: 3, time: '11:16:02.123456' }, { number: 4, time: '11:16:03.123456' }] },
  ],
};

export function networkEvidence(kind, id) {
  if (kind === 'capture') {
    const pair = capture.conversations.find(row => row.id === id);
    if (!pair) return null;
    return {
      title: capture.id + ' · ' + pair.name,
      detail: `${pair.packets[0].time} UTC · ${pair.from} ↔ ${pair.to} · 2 packets · ${2 * pair.bytes} wire bytes. ${pair.reason}`,
    };
  }
  const flow = kind === 'flow' && flows.find(row => row.id === id);
  if (!flow) return null;
  return {
    title: flow.protocol + ' connection · ' + id,
    detail: `${flow.time} UTC · ${flow.from} → ${flow.to}. ${flow.reason}`,
  };
}
