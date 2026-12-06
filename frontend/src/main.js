import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import './style.css'

import Login from './views/Login.vue'
import Overview from './views/Overview.vue'
import Clients from './views/Clients.vue'
import Exits from './views/Exits.vue'
import Rules from './views/Rules.vue'
import Monitors from './views/Monitors.vue'
import Settings from './views/Settings.vue'
import Events from './views/Events.vue'
import Traffic from './views/Traffic.vue'

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/login', component: Login, meta: { bare: true } },
    { path: '/', component: Overview },
    { path: '/clients', component: Clients },
    { path: '/exits', component: Exits },
    { path: '/rules', component: Rules },
    { path: '/monitors', component: Monitors },
    { path: '/settings', component: Settings },
    { path: '/events', component: Events },
    { path: '/traffic', component: Traffic },
  ],
})

createApp(App).use(router).mount('#app')
