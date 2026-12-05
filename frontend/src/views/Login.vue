<template>
  <div style="max-width: 340px; margin: 12vh auto">
    <div class="card">
      <h1>Каскад VPN</h1>
      <form @submit.prevent="submit">
        <label class="f"><span>Логин</span><input v-model="login" autocomplete="username" autofocus /></label>
        <label class="f"><span>Пароль</span><input v-model="password" type="password" autocomplete="current-password" /></label>
        <button class="primary" :disabled="busy" style="width: 100%">Войти</button>
      </form>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api'

const router = useRouter()
const login = ref('admin')
const password = ref('')
const busy = ref(false)

async function submit() {
  busy.value = true
  try {
    await api('login', { method: 'POST', body: { login: login.value, password: password.value } })
    router.push('/')
  } finally {
    busy.value = false
  }
}
</script>
