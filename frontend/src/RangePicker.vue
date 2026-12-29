<script setup lang="ts">
import { ref } from 'vue'
import NavIcon from './NavIcon.vue'
import { t } from './locale'
const emit=defineEmits<{apply:[range:{end:number;span:number}]}>()
const panel=ref<HTMLElement>()
const local=(ms:number)=>new Date(ms-new Date(ms).getTimezoneOffset()*60000).toISOString().slice(0,16)
const start=ref(local(Date.now()-86400000)), end=ref(local(Date.now()))
const error=ref(false)
function submit() {
  const until=Date.parse(end.value)
  const seconds=(until-Date.parse(start.value))/1000
  error.value=!(seconds>=60 && seconds<=604800 && until<=Date.now())
  if(error.value)return
  // Equal whole-second buckets. Extend the beginning by at most 12 seconds.
  emit('apply',{end:until,span:Math.ceil(seconds/24)*24})
  panel.value?.hidePopover()
}
</script>
<template>
  <button class="icon-action calendar" type="button" popovertarget="date-range" :title="t('Выбрать даты')" :aria-label="t('Выбрать даты')"><NavIcon name="calendar"/></button>
  <form id="date-range" ref="panel" popover class="sheet" @submit.prevent="submit">
    <h3>{{t('Период')}}</h3>
    <label>{{t('Начало')}}<input v-model="start" type="datetime-local" required></label>
    <label>{{t('Конец')}}<input v-model="end" type="datetime-local" required></label>
    <small>{{t('Местное время · до 7 дней')}}</small>
    <p v-if="error" class="error" role="alert">{{t('Укажите прошедший период от минуты до 7 дней.')}}</p>
    <button class="primary" type="submit">{{t('Применить')}}</button>
  </form>
</template>
