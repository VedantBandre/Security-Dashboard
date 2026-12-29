export const labels = {
  new: 'New',
  investigating: 'Investigating',
  resolved: 'Resolved',
  true_positive: 'True positive',
  false_positive: 'False positive',
  benign: 'Benign',
};

export function displayTitle(row) {
  const title = row.finding.title + ' — ' + row.finding.ip_address;
  return row.title === title || row.title === 'Demo: ' + title ? row.finding.title : row.title;
}
export const number = (id) => String(id).padStart(3, '0');
export function openCase(id) {
  location.hash = 'investigations/' + id;
}
