<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue'
import { Sun, Moon } from '@lucide/vue'
import { t } from './locale'
import { applyTheme, savedTheme, type ConsoleTheme } from './theme'
const props = defineProps<{modelValue: ConsoleTheme}>()
const emit = defineEmits<{ 'update:modelValue':[theme:ConsoleTheme] }>()
function change(theme:ConsoleTheme, persist=true) {
  applyTheme(theme,persist)
  emit('update:modelValue',theme)
}
function sync(e:StorageEvent) {
  if(e.key==='dns-console-theme') change(savedTheme(),false)
}
onMounted(()=>window.addEventListener('storage',sync))
onUnmounted(()=>window.removeEventListener('storage',sync))
</script>
<template>
  <button type="button" class="theme-toggle" :aria-label="t('Тёмный режим')" :aria-pressed="props.modelValue==='dark-blue'"
    :title="t(props.modelValue==='marine'?'Тёмный режим':'Светлый режим')" @click="change(props.modelValue==='marine'?'dark-blue':'marine')">
    <Moon v-if="modelValue==='marine'" :size="18" aria-hidden="true"/><Sun v-else :size="18" aria-hidden="true"/>
  </button>
</template>
