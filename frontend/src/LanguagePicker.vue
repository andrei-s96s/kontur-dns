<script setup lang="ts">
import { language, setLanguage, t } from './locale'
</script>
<template>
  <select class="locale-picker" :value="language" :aria-label="t('Язык интерфейса')"
    @change="setLanguage(($event.target as HTMLSelectElement).value)">
    <option value="ru" lang="ru">RU</option>
    <option value="en" lang="en">EN</option>
  </select>
</template>
<style scoped>
.locale-picker { min-height: 38px; min-width: 60px; padding-inline: 9px 23px; font: 600 12px var(--sans); }
@media (pointer: coarse) { .locale-picker { min-height: 44px; } }
</style>
