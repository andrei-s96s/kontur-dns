<script setup lang="ts">
import { t } from './locale'
import { computed, nextTick, onMounted, onUnmounted, ref, useId } from 'vue'
import { applyTheme, savedTheme, themes, type ConsoleTheme } from './theme'

const props = defineProps<{ modelValue: ConsoleTheme }>()
const emit = defineEmits<{ 'update:modelValue': [theme: ConsoleTheme] }>()
const open = ref(false)
const root = ref<HTMLElement | null>(null)
const trigger = ref<HTMLButtonElement | null>(null)
const menu = ref<HTMLElement | null>(null)
const menuPosition = ref({ left: '0px', top: '0px' })
const menuId = useId()
const selected = computed(() => themes.find(theme => theme.id === props.modelValue) ?? themes[0])

function closeMenu(restoreFocus = false) {
  open.value = false
  if (restoreFocus) trigger.value?.focus()
}

async function openMenu(index = themes.findIndex(theme => theme.id === props.modelValue)) {
  open.value = true
  await nextTick()
  if (!trigger.value || !menu.value) return
  const anchor = trigger.value.getBoundingClientRect()
  const bounds = menu.value.getBoundingClientRect()
  menuPosition.value = {
    left: Math.max(12, Math.min(anchor.right - bounds.width, window.innerWidth - bounds.width - 12)) + 'px',
    top: (anchor.bottom + bounds.height + 8 > window.innerHeight - 12
      ? Math.max(12, anchor.top - bounds.height - 8) : anchor.bottom + 8) + 'px',
  }
  menu.value?.querySelectorAll<HTMLButtonElement>('[role="menuitemradio"]')[Math.max(0, index)]?.focus()
}

function selectTheme(theme: ConsoleTheme) {
  applyTheme(theme)
  emit('update:modelValue', theme)
  closeMenu(true)
}

function onKeydown(event: KeyboardEvent) {
  const options = Array.from(menu.value?.querySelectorAll<HTMLButtonElement>('[role="menuitemradio"]') ?? [])
  const current = options.indexOf(document.activeElement as HTMLButtonElement)
  let next = current
  if (event.key === 'ArrowDown') next = (current + 1) % options.length
  else if (event.key === 'ArrowUp') next = (current - 1 + options.length) % options.length
  else if (event.key === 'Home') next = 0
  else if (event.key === 'End') next = options.length - 1
  else if (event.key === 'Escape') {
    event.preventDefault()
    closeMenu(true)
    return
  } else if (event.key === 'Tab') {
    closeMenu(true)
    return
  } else return
  event.preventDefault()
  options[next]?.focus()
}

function onPointerDown(event: PointerEvent) {
  if (!root.value?.contains(event.target as Node)) closeMenu()
}

function onFocusOut(event: FocusEvent) {
  if (!root.value?.contains(event.relatedTarget as Node | null)) closeMenu()
}

function onStorage(event: StorageEvent) {
  if (event.key !== 'dns-console-theme') return
  const theme = savedTheme()
  applyTheme(theme, false)
  emit('update:modelValue', theme)
}

function onViewportChange(event: Event) {
  if (event.type === 'scroll' && event.target === menu.value) return
  closeMenu()
}

onMounted(() => {
  document.addEventListener('pointerdown', onPointerDown)
  window.addEventListener('storage', onStorage)
  window.addEventListener('resize', onViewportChange)
  window.addEventListener('scroll', onViewportChange, true)
})
onUnmounted(() => {
  document.removeEventListener('pointerdown', onPointerDown)
  window.removeEventListener('storage', onStorage)
  window.removeEventListener('resize', onViewportChange)
  window.removeEventListener('scroll', onViewportChange, true)
})
</script>

<template>
  <div ref="root" class="theme-picker" @focusout="onFocusOut">
    <button ref="trigger" type="button" class="theme-trigger" aria-haspopup="menu"
        :aria-expanded="open" :aria-controls="menuId" :aria-label="t('Тема оформления: ') + t(selected.label)"
        @click="open ? closeMenu() : openMenu()"
        @keydown.down.prevent="openMenu(0)" @keydown.up.prevent="openMenu(themes.length - 1)"
        @keydown.esc="open && ($event.preventDefault(), closeMenu(true))">
      <span class="theme-swatch" :style="{ '--theme-background': selected.background, '--theme-accent': selected.accent }" aria-hidden="true"></span>
      <span>{{ t(selected.label) }}</span>
    </button>
    <div v-if="open" :id="menuId" ref="menu" class="theme-menu" :style="menuPosition" role="menu" :aria-label="t('Тема оформления')" @keydown="onKeydown">
      <button v-for="theme in themes" :key="theme.id" type="button" role="menuitemradio" tabindex="-1"
          :aria-checked="modelValue === theme.id" @click="selectTheme(theme.id)">
        <span class="theme-swatch" :style="{ '--theme-background': theme.background, '--theme-accent': theme.accent }" aria-hidden="true"></span>
        <span>{{ t(theme.label) }}</span>
        <svg v-if="modelValue === theme.id" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="m3.5 8 3 3 6-6" /></svg>
      </button>
    </div>
  </div>
</template>
