<script setup lang="ts">
import { t } from './locale'
import { ref } from 'vue'
import { confirmNavigation } from './navigation'

const submitting = ref(false)
const error = ref('')

async function signOut() {
  if (submitting.value || !confirmNavigation()) return
  submitting.value = true
  error.value = ''
  try {
    const response = await fetch('/api/v1/auth/logout', { method: 'POST' })
    if (response.status === 204 || response.status === 401) {
      window.location.assign('/login')
      return
    }
    error.value = 'Не удалось завершить сессию.'
  } catch {
    error.value = 'Не удалось связаться с сервером.'
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <button type="button" class="theme-switch" :disabled="submitting" @click="signOut">
    {{ submitting ? t('Выходим…') : t('Выйти') }}
  </button>
  <span v-if="error" class="error" role="alert">{{ t(error) }}</span>
</template>
