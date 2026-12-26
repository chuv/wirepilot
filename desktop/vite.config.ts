import { defineConfig } from 'vite'

export default defineConfig({
  base: './',
  build: {
    target: 'es2022',
    assetsInlineLimit: 160_000,
    modulePreload: false,
    cssCodeSplit: false,
  },
})
