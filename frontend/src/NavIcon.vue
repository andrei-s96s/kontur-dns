<script setup lang="ts">
defineProps<{ name: string }>()
const paths: Record<string, string> = {
  overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  queries: 'M4 5h16M4 12h10M4 19h10M17 16l4 3-4 3',
  audit: 'M8 3H5v18h14V3h-3M8 2h8v4H8zM8 11h8M8 16h5',
  guide: 'M12 5c-3-2-6-2-10-1v15c4-1 7-1 10 1 3-2 6-2 10-1V4c-4-1-7-1-10 1v15',
  logs: 'M4 3h16v18H4zM8 8h8M8 12h8M8 16h5',
  alerts: 'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M9 21h6',
  upstreams: 'M4 20 20 4M9 4h11v11M4 4v6M4 14v6h6',
  rules: 'M4 5h16M4 12h16M4 19h16M8 3v4M16 10v4M10 17v4',
  geo: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M3 12h18M12 3c-5 5-5 13 0 18 5-5 5-13 0-18',
  dga: 'M12 2 3 6v6c0 5 9 10 9 10s9-5 9-10V6zM7 12h3l2-5 2 10 2-5h2',
  forwarding: 'M3 7h17l-4-4M21 17H4l4 4M20 7l-4 4M4 17l4-4',
  zones: 'M3 10 12 3l9 7v11H3zM9 21v-8h6v8',
  feeds: 'M20 8a8 8 0 1 0 0 8M20 3v5h-5M8 12h8M8 16h5',
  categories: 'M3 7V3h7l11 11-7 7L3 10zM7 7h.01',
  records: 'M3 5h18v14H3zM3 10h18M8 10v9M12 14h5',
  allowlist: 'M4 12l5 5L20 6',
  blacklist: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M6 6l12 12',
  cache: 'M3 5h18v6H3zM3 15h18v6H3zM7 8h.01M7 18h.01M16 8h2M16 18h2',
  'dns-client': 'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14M15 15l6 6M6 10h8M10 6v8',
  cluster: 'M3 3h7v6H3zM14 15h7v6h-7zM6 9v9h8M14 6h4v5',
  storage: 'M3 6c0-5 18-5 18 0s-18 5-18 0M3 6v12c0 5 18 5 18 0V6M3 12c0 5 18 5 18 0',
  backups: 'M4 7h16v14H4zM3 3h18v4H3zM9 12h6',
  integrations: 'M8 3v5M16 3v5M5 8h14v3a7 7 0 0 1-14 0zM12 18v4',
  access: 'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21v-2a8 8 0 0 1 16 0v2',
}
</script>
<template>
  <svg class="nav-icon" aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path :d="paths[name] || paths.logs" /></svg>
</template>
