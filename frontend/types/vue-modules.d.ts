// TypeScript 7 checks standalone modules. vue-tsc checks the actual SFC contracts separately.
declare module '*.vue' {
  const component: import('vue').DefineComponent
  export default component
}
