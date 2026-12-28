<script setup lang="ts">
import { language, setLanguage, t } from './locale'
async function changeLanguage(event: Event) {
  const picker = event.target as HTMLSelectElement
  picker.disabled = true
  try { await setLanguage(picker.value) }
  finally { picker.value = language.value; picker.disabled = false }
}
</script>
<template>
  <select class="locale-picker" :value="language" :aria-label="t('Язык интерфейса')"
    @change="changeLanguage">
    <option value="ru" lang="ru">RU</option>
    <option value="en" lang="en">EN</option>
  </select>
</template>
<style scoped>
.locale-picker { min-height: 38px; min-width: 60px; padding-inline: 9px 23px; font: 600 12px var(--sans); }
@media (pointer: coarse) { .locale-picker { min-height: 44px; } }
</style>
