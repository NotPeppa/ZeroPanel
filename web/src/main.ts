import { createApp, h } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import App from './App.vue'
import { getEntryBase } from './api'
import './styles/modern.css'

const EmptyRoute = { render: () => h('span') }

const router = createRouter({
  history: createWebHistory(getEntryBase() || '/'),
  routes: [
    { path: '/login', component: EmptyRoute },
    { path: '/:pathMatch(.*)*', component: EmptyRoute }
  ]
})

createApp(App).use(router).mount('#app')
