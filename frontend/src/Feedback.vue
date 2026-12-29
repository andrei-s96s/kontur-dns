<script setup lang="ts">
import {watch,ref} from 'vue'
import {answer,toast,promptText} from './feedback'
import {t} from './locale'
const modal=ref<HTMLDialogElement>()
watch(promptText,value=>{
  if(value)modal.value?.showModal()
  else modal.value?.close()
},{flush:'post'})
</script>
<template>
  <dialog class="confirmation" ref="modal" aria-labelledby="decision-text" @cancel.prevent="answer(false)">
    <p id="decision-text">{{promptText}}</p>
    <div class="controls">
      <button autofocus @click="answer(false)">{{t('Отмена')}}</button>
      <button class="danger" @click="answer(true)">{{t('Подтвердить')}}</button>
    </div>
  </dialog>
  <div v-if="toast" class="toast" role="status">{{toast}}</div>
</template>
