<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import NavIcon from './NavIcon.vue'
import { t } from './locale'
const events = ref<{id:string;title:string;state:string;message:string}[]>([])
const count = ref(0)
const error = ref(false)
let timer:number
let busy=false
async function refresh() {
  if(document.hidden || busy) return
  busy=true
  try {
    const r=await fetch((import.meta.env.VITE_API_URL??'')+'/api/v1/alerts',{cache:'no-store',signal:AbortSignal.timeout(10000)})
    if(!r.ok) throw Error()
    const info=await r.json()
    count.value=info.unacknowledged_count ?? 0
    events.value=(info.events??[]).filter((e:{state:string})=>e.state!=='resolved').slice(0,5)
    error.value=false
  }catch{error.value=true}finally{busy=false}
}
onMounted(()=>{void refresh();timer=window.setInterval(refresh,60000)})
onUnmounted(()=>clearInterval(timer))
</script>
<template>
  <button class="icon-action" popovertarget="notice-center" :aria-label="t('Оповещения')+' · '+count" @click="refresh"><NavIcon name="alerts"/><b v-if="count && !error">{{count}}</b></button>
  <section id="notice-center" popover class="sheet">
    <h3>{{t('Оповещения')}}</h3>
    <p v-if="error">{{t('Нет данных')}}</p>
    <p v-else-if="!events.length">{{t('Нет активных оповещений')}}</p>
    <article v-for="e in error ? [] : events" :key="e.id"><strong>{{e.title}}</strong><p>{{e.message}}</p></article>
    <a href="/alerts">{{t('Все оповещения')}}</a>
  </section>
</template>
