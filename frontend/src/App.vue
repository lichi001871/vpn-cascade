<template>
  <router-view v-if="$route.meta.bare" />
  <div v-else class="layout">
    <nav class="side">
      <div class="brand">Каскад VPN</div>
      <router-link to="/">Обзор</router-link>
      <router-link to="/clients">Клиенты</router-link>
      <router-link to="/exits">Выходные узлы</router-link>
      <router-link to="/rules">Маршруты</router-link>
      <router-link to="/traffic">Трафик</router-link>
      <router-link to="/monitors">Мониторинг</router-link>
      <router-link to="/events">Журнал</router-link>
      <router-link to="/settings">Настройки</router-link>
      <div class="bottom"><a href="#" @click.prevent="logout">Выйти</a></div>
    </nav>
    <main><router-view /></main>
  </div>
  <div v-if="toast.text" class="toast" :class="toast.kind">{{ toast.text }}</div>
</template>

<script setup>
import { api, toast } from './api'

async function logout() {
  await api('logout', { method: 'POST' })
  location.hash = '#/login'
}
</script>
