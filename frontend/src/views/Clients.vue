<template>
  <div class="row"><h1>Клиенты</h1><span class="spacer" />
    <form class="row" @submit.prevent="add">
      <input v-model="newName" placeholder="Имя устройства" required />
      <button class="primary">Добавить</button>
    </form>
  </div>
  <p class="muted">Протокол AmneziaWG 3.1. Нужно приложение AmneziaVPN версии 5.0.1.5 или новее.</p>

  <div class="card">
    <table>
      <tr><th>Имя</th><th>Адрес</th><th>Заметка</th><th>Состояние</th><th></th></tr>
      <tr v-for="c in clients" :key="c.id">
        <td>{{ c.name }}</td>
        <td><code>{{ c.ip }}</code></td>
        <td class="muted">{{ c.note }}</td>
        <td>
          <span class="badge" :class="c.enabled ? 'ok' : ''">{{ c.enabled ? 'включён' : 'выключен' }}</span>
        </td>
        <td class="row" style="justify-content: flex-end">
          <button @click="show(c)">Конфиг</button>
          <button @click="toggle(c)">{{ c.enabled ? 'Выключить' : 'Включить' }}</button>
          <button class="danger" @click="del(c)">Удалить</button>
        </td>
      </tr>
      <tr v-if="!clients.length"><td colspan="5" class="muted">Пока нет клиентов</td></tr>
    </table>
  </div>

  <div v-if="cur" class="modal-bg" @click.self="cur = null">
    <div class="modal">
      <div class="row"><h2>{{ cur.name }}</h2><span class="spacer" /><button @click="cur = null">Закрыть</button></div>
      <div class="row" style="margin-bottom: 12px">
        <button :class="{ primary: tab === 'vpn' }" @click="tab = 'vpn'">Ключ vpn://</button>
        <button :class="{ primary: tab === 'conf' }" @click="tab = 'conf'">Файл .conf</button>
      </div>
      <template v-if="cfg">
        <template v-if="tab === 'vpn'">
          <p class="muted small">Отправьте ключ на устройство и вставьте в AmneziaVPN: «Добавить сервер» → «Вставить ключ».
            Для сканирования камерой удобнее QR на вкладке «Файл .conf» — он вдвое короче.</p>
          <pre>{{ cfg.vpn_link }}</pre>
          <button @click="copy(cfg.vpn_link)">Скопировать ключ</button>
        </template>
        <template v-else>
          <div style="text-align: center">
            <img :src="`api/clients/${cur.id}/qr.png?kind=conf&t=${stamp}`" style="max-width: 100%; background: #fff; padding: 6px" />
          </div>
          <p class="muted small">QR сканируется в AmneziaVPN («Сканировать QR»); файл подходит для AmneziaVPN и AmneziaWG.</p>
          <pre>{{ cfg.conf }}</pre>
          <div class="row">
            <button @click="copy(cfg.conf)">Скопировать</button>
            <button @click="download">Скачать {{ cfg.filename }}</button>
          </div>
        </template>
      </template>
    </div>
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { api, notify } from '../api'

const clients = ref([])
const newName = ref('')
const cur = ref(null)
const cfg = ref(null)
const tab = ref('vpn')
const stamp = ref(0)

async function load() {
  clients.value = await api('clients')
}
async function add() {
  const r = await api('clients', { method: 'POST', body: { name: newName.value } })
  newName.value = ''
  await load()
  show(r.client)
}
async function toggle(c) {
  await api(`clients/${c.id}`, { method: 'PATCH', body: { enabled: !c.enabled } })
  await load()
}
async function del(c) {
  if (!confirm(`Удалить клиента «${c.name}»? Его конфиг перестанет работать.`)) return
  await api(`clients/${c.id}`, { method: 'DELETE' })
  await load()
}
async function show(c) {
  cur.value = c
  cfg.value = null
  stamp.value = Date.now()
  try {
    cfg.value = await api(`clients/${c.id}/config`)
  } catch {
    cur.value = null
  }
}
async function copy(t) {
  await navigator.clipboard.writeText(t)
  notify('Скопировано')
}
function download() {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([cfg.value.conf], { type: 'text/plain' }))
  a.download = cfg.value.filename
  a.click()
}
onMounted(load)
</script>
