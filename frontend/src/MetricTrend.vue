<script setup lang="ts">
import { computed } from 'vue'
type Metric = 'queries' | 'latency_p95_ms' | 'blocked' | 'cache_hits'
const props = defineProps<{ buckets: (Record<Metric, number | null> & {cache_known: number})[], field: Metric }>()
const line = computed(() => {
  const values = props.buckets.map(row => props.field === 'cache_hits' && !row.cache_known ? null : row[props.field])
  const valid = values.filter((n): n is number => n !== null && Number.isFinite(n))
  if (valid.length < 2) return ''
  const low = Math.min(...valid)
  const span = Math.max(...valid) - low
  return values.map((n, i) => {
    if (n == null || !Number.isFinite(n)) return ''
    const y = span ? 32 - 28 * (n - low) / span : 18
    return (Number.isFinite(values[i - 1]) ? 'L' : 'M') + (i * 120 / (values.length - 1)).toFixed(1) + ' ' + y.toFixed(1)
  }).join(' ')
})
</script>
<template>
  <svg v-if="line" class="trend" aria-hidden="true" viewBox="0 0 120 36" preserveAspectRatio="none">
    <path :d="line" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
  </svg>
</template>
