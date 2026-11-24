import { createApp } from 'vue'
import App from './App.vue'
import { router } from './router.js'
// brand: local fonts (Vazirmatn/Inter) and design tokens, shared with the
// subscription page (internal/brand/files)
import '../../internal/brand/files/fonts.css'
import '../../internal/brand/files/tokens.css'
import './style.css'

createApp(App).use(router).mount('#app')
