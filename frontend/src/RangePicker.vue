<script setup lang="ts">
import { ref } from 'vue'
import NavIcon from './NavIcon.vue'
import { t } from './locale'
const emit=defineEmits<{apply:[range:{end:number;span:number}]}>()
const props=defineProps<{hours:string; range:{end:number;span:number}|null}>()
const zone=Intl.DateTimeFormat().resolvedOptions().timeZone
function open() {
  const until=props.range?.end ?? Date.now()
  start.value=local(until-(props.range?.span ?? Number(props.hours)*3600)*1000)
  end.value=local(until)
  error.value=false
}
const panel=ref<HTMLElement>()
const local=(ms:number)=>new Date(ms-new Date(ms).getTimezoneOffset()*60000).toISOString().slice(0,16)
const start=ref(local(Date.now()-86400000)), end=ref(local(Date.now()))
const error=ref(false)
function submit() {
  const until=Date.parse(end.value)
  if(!Number.isFinite(until)||!Number.isFinite(Date.parse(start.value))){error.value=true;return}
  const seconds=(until-Date.parse(start.value))/1000
  error.value=local(until)!==end.value || local(Date.parse(start.value))!==start.value || !(seconds>=60 && seconds<=604800 && until<=Date.now())
  if(error.value)return
  emit('apply',{end:until,span:seconds})
  panel.value?.hidePopover()
}
</script>
<template>
  <button class="icon-action calendar" type="button" @click="open" popovertarget="date-range" :title="t('Выбрать даты')" :aria-label="t('Выбрать даты')"><NavIcon name="calendar"/></button>
  <form id="date-range" ref="panel" popover class="sheet" @submit.prevent="submit">
    <h3>{{t('Период')}}</h3>
    <label>{{t('Начало')}}<input v-model="start" type="datetime-local" required></label>
    <label>{{t('Конец')}}<input v-model="end" type="datetime-local" required></label>
    <small>{{zone}} · {{t('Конец не включается · до 7 дней')}}</small>
    <p v-if="error" class="error" role="alert">{{t('Укажите прошедший период от минуты до 7 дней.')}}</p>
    <button class="primary" type="submit">{{t('Применить')}}</button>
  </form>
</template>
