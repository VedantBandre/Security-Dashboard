const paths = {
  activity: 'M2 12h5l3-9 4 18 3-9h5',
  folder: 'M3 5h7l2 3h9v12H3z',
  user: 'M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM4 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2',
  events: 'M5 3h14v18H5zM9 8h6M9 12h6M9 16h4',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3',
  info: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM12 11v5m0-9v.3',
  link: 'M10 14l4-4M7 12l-2 2a4 4 0 1 0 5 5l2-2m0-10 2-2a4 4 0 0 1 5 5l-2 2',
  history: 'M3 4v6h6M3 10a9 9 0 1 1 2 8M12 7v5l3 2',
  up: 'm6 15 6-6 6 6',
  down: 'm6 9 6 6 6-6',
  eye: 'M2 12Q12 -3 22 12Q12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z',
  hide: 'M3 3l18 18M5 8l-3 4q6 8 13 6M10 5q7-1 12 7l-3 4',
  flag: 'M5 21V4q4-2 7 0t8 0v10q-5 2-8 0t-7 0',
  calendar: 'M3 5h18v16H3zM7 3v4m10-4v4M3 10h18',
  check: 'M4 13l5 5L20 6',
  shield: 'M12 3 4 6v6c0 4 3.5 7 8 9 4.5-2 8-5 8-9V6l-8-3Z',
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  alert: 'm12 3 10 18H2L12 3Zm0 6v5m0 3v.1',
  sun: 'M12 3V1m0 22v-2M3 12H1m22 0h-2M5 5 3 3m18 18-2-2M5 19l-2 2M21 3l-2 2M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z',
  moon: 'M20 15.5A9 9 0 0 1 8.5 4 9 9 0 1 0 20 15.5Z',
  refresh: 'M20 7v5h-5M4 17v-5h5M5 8a8 8 0 0 1 13-3l2 3M4 16l2 3a8 8 0 0 0 13-3',
  search: 'M21 21l-5-5M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z',
  download: 'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
  arrow: 'M5 12h14m-5-5 5 5-5 5',
  close: 'm6 6 12 12M6 18 18 6',
};

export default function Icon({ name, size = 18 }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]} /></svg>;
}
