<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { Pause, Play } from '@lucide/vue'
import { t } from './locale'
const canvas=ref<HTMLCanvasElement>()
const reduced=matchMedia('(prefers-reduced-motion: reduce)')
const paused=ref(reduced.matches)
let frame=0, elapsed=0, last=0, view=0
let observer:ResizeObserver
const tau=2*Math.PI
// Filaments wind around a tilted, gently undulating torus.
const samples=Array.from({length:241},(_,i)=>{
  const u=i*tau/240
  return {x:Math.cos(u),y:Math.sin(u),a:Math.sin(3*u),b:Math.cos(3*u),u}
})
function paint(){
  const ctx=canvas.value?.getContext('2d')
  if(!ctx||!view)return
  const time=elapsed/1000
  const tilt=.77+.12*Math.cos(time*.28)
  const ct=Math.cos(tilt),st=Math.sin(tilt)
  const angle=.18*Math.sin(time*.23)-.55
  const co=Math.cos(angle),si=Math.sin(angle)
  ctx.clearRect(0,0,view,view)
  ctx.save()
  ctx.translate(view/2,view/2)
  ctx.scale(view/820,view/820)
  ctx.globalCompositeOperation='lighter'
  for(let j=0;j<84;j++){
    const v=tau*j/84
    const wave=Math.cos(v+time*.26)
    const z=Math.sin(v+time*.26)
    const stride=Math.sin(time*.3)*.23
    ctx.beginPath()
    for(const p of samples){
      const r=255+78*wave+23*p.b+20*p.a*z
      const x=p.x*r
      const y=p.y*r
      const h=92*z+72*p.a+40*p.b*wave+stride*r*p.x
      const d=y*st+h*ct
      const k=1300/(1300-d)
      const b=y*ct-h*st
      const px=(x*co-b*si)*k,py=(x*si+b*co)*k
      ctx.lineTo(px,py)
    }
    ctx.closePath()
    ctx.strokeStyle=j%12===0?'rgba(148,255,219,.58)':z>0?'rgba(44,235,183,.29)':'rgba(56,156,188,.23)'
    ctx.lineWidth=j%12===0?1.35:.85
    ctx.stroke()
    if(j%12===0) {
      ctx.save()
      ctx.setLineDash([3,48,1,7])
      ctx.lineCap='round'
      ctx.lineDashOffset=-time*(j%24===0?10:-7)
      ctx.strokeStyle='rgba(128,255,220,.82)'
      ctx.lineWidth=2.6
      ctx.stroke()
      ctx.restore()
    }
  }
  ctx.restore()
}
function render(now:number){
  if(paused.value||document.hidden)return
  if(now-last>=40){
    elapsed+=Math.min(75,now-last)
    last=now
    paint()
  }
  frame=requestAnimationFrame(render)
}
function schedule(){
  cancelAnimationFrame(frame)
  if(!paused.value&&!document.hidden)frame=requestAnimationFrame(render)
}
function motion(){paused.value=reduced.matches;schedule()}
onMounted(()=>{
  const el=canvas.value!
  observer=new ResizeObserver(()=>{
    view=el.width=el.height=Math.min(1500,Math.round(el.clientWidth*devicePixelRatio))
    paint()
  })
  observer.observe(el)
  reduced.addEventListener('change',motion)
  document.addEventListener('visibilitychange',schedule)
  schedule()
})
onUnmounted(()=>{
  cancelAnimationFrame(frame)
  observer.disconnect()
  reduced.removeEventListener('change',motion)
  document.removeEventListener('visibilitychange',schedule)
})
</script>
<template>
  <canvas ref="canvas" aria-hidden="true" class="signal-art"></canvas>
  <button type="button" class="motion-toggle" :aria-label="t(paused?'Включить анимацию':'Остановить анимацию')" @click="paused=!paused;schedule()">
    <Play v-if="paused" :size="15"/><Pause v-else :size="15"/>
  </button>
</template>
