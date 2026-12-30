<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import NavIcon from './NavIcon.vue'
import { t } from './locale'
const props = defineProps<{updates?:boolean}>()
const release = ref('')
function changed(event: Event) { release.value = (event as CustomEvent).detail || '' }
async function checkCache() {
  if (!props.updates || document.hidden) return
  try {
    const r = await fetch((import.meta.env.VITE_API_URL??'')+'/api/v1/backup/full/maintenance/release',
      {cache:'no-store',signal:AbortSignal.timeout(10000)})
    release.value = r.ok ? (await r.json()).available || '' : ''
  } catch { release.value = '' }
}
const events = ref<{id:string;title:string;state:string;message:string}[]>([])
const count = ref(0)
const error = ref(false)
let timer:number
let busy=false
async function refresh() {
  if(document.hidden || busy) return
  busy=true
  void checkCache()
  try {
    const r=await fetch((import.meta.env.VITE_API_URL??'')+'/api/v1/alerts',{cache:'no-store',signal:AbortSignal.timeout(10000)})
    if(!r.ok) throw Error()
    const info=await r.json()
    count.value=info.unacknowledged_count ?? 0
    events.value=(info.events??[]).filter((e:{state:string})=>e.state!=='resolved').slice(0,5)
    error.value=false
  }catch{error.value=true}finally{busy=false}
}
onMounted(()=>{window.addEventListener("kontur-release", changed);void refresh();timer=window.setInterval(refresh,60000)})
onUnmounted(()=>{window.removeEventListener("kontur-release", changed);clearInterval(timer)})
</script>
<template>
  <button class="icon-action" popovertarget="notice-center" :aria-label="t('Оповещения')+' · '+(count+Number(!!release))" @click="refresh"><NavIcon name="alerts"/><b v-if="release || (count && !error)">{{count+Number(!!release)}}</b></button>
  <section id="notice-center" popover class="sheet">
    <h3>{{t('Оповещения')}}</h3>
    <a v-if="release" href="/cluster">{{ t('Доступно обновление') }} · {{ release }}</a>
    <p v-if="error">{{t('Нет данных')}}</p>
    <p v-else-if="!events.length && !release">{{t('Нет активных оповещений')}}</p>
    <article v-for="e in error ? [] : events" :key="e.id"><strong>{{e.title}}</strong><p>{{e.message}}</p></article>
    <a href="/alerts">{{t('Все оповещения')}}</a>
  </section>
</template>
