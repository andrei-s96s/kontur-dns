<script setup lang="ts">
import { onMounted, ref } from 'vue'

const endpoint = (import.meta.env.VITE_API_URL ?? '') + '/api/v1/settings/clickhouse/retention'
const current = ref<number>()
const days = ref<number>()
const busy = ref(false)
const message = ref('')

async function update(save = false) {
  if (busy.value) return
  const shorten = save && current.value !== undefined && days.value !== undefined && days.value < current.value
  if (shorten && !window.confirm(`Сократить срок с ${current.value} до ${days.value} дн.? ClickHouse безвозвратно удалит события старше нового срока.`)) return
  busy.value = true
  message.value = ''
  try {
    const response = await fetch(endpoint, save ? {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ days: days.value, expected_days: current.value, confirm_shortening: shorten }),
    } : { cache: 'no-store' })
    const data = await response.json()
    if (!response.ok) {
      const errors: Record<string, string> = {
        clickhouse_not_configured: 'Сначала сохраните подключение к ClickHouse.',
        unsupported_retention: 'В таблице нет стандартного срока хранения. Проверьте TTL в ClickHouse.',
        retention_changed: 'Срок уже изменён. Обновите данные и проверьте новое значение.',
        retention_unverified: 'Не удалось подтвердить изменение. Обновите данные.',
      }
      message.value = errors[data.detail] ?? 'Проверьте подключение и права пользователя ClickHouse на чтение схемы и изменение TTL.'
      current.value = undefined
      return
    }
    current.value = days.value = data.days
    if (save) message.value = 'Срок хранения изменён.'
  } catch {
    current.value = undefined
    message.value = 'Не удалось проверить срок хранения. Обновите данные.'
  } finally {
    busy.value = false
  }
}
onMounted(() => update())
</script>

<template>
  <form class="panel settings" @submit.prevent="update(true)">
    <h2>Хранение DNS-событий</h2>
    <fieldset :disabled="busy">
      <template v-if="current">
        <p>Срок в ClickHouse — {{ current }} дн.</p>
        <label>Срок хранения в днях
          <input v-model.number="days" type="number" min="1" max="36500" required>
        </label>
        <p class="field-hint">Срок отсчитывается от времени события. ClickHouse удаляет данные в фоне, поэтому старые записи могут оставаться в журнале дольше.</p>
      </template>
      <div class="form-footer">
        <button type="button" @click="update()">Обновить данные</button>
        <button v-if="current" class="primary" type="submit" :disabled="days === current">Сохранить срок</button>
      </div>
    </fieldset>
    <p role="status">{{ busy ? 'Проверяем срок хранения…' : message }}</p>
  </form>
</template>
