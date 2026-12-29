import {ref} from 'vue'
export const toast=ref('')
let timer:number
export function notify(text:string){
  toast.value=text
  window.clearTimeout(timer)
  timer=window.setTimeout(()=>toast.value='',3500)
}
export const promptText=ref('')
let complete: ((ok:boolean)=>void)|undefined
export function ask(message:string):Promise<boolean>{
  if(complete)return Promise.resolve(false)
  return new Promise(resolve=>{complete=resolve;promptText.value=message})
}
export function answer(ok:boolean){
  complete?.(ok)
  complete=undefined
  promptText.value=''
}
