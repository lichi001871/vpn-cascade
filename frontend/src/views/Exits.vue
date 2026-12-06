<template>
  <div class="row"><h1>Выходные узлы</h1><span class="spacer" /><button class="primary" @click="openNew">Добавить выход</button></div>
  <p class="muted">Выход — отдельный VPS (обычно за рубежом). Трафик по маршрутам с этим выходом шифруется и уходит через него.</p>

  <div class="card">
    <table>
      <tr><th>Имя</th><th>Адрес</th><th>Транспорт</th><th>Состояние</th><th>Последний сигнал</th><th></th></tr>
      <tr v-for="e in exits" :key="e.id">
        <td>{{ e.name }}</td>
        <td><code v-if="e.host">{{ e.host }}:{{ e.port }}</code><span v-else class="muted">не подключён</span></td>
        <td>{{ NAMES[e.transport] || e.transport }}<div class="muted small">{{ e.sni }}</div></td>
        <td>
          <span v-if="!e.enabled" class="badge">выключен</span>
          <span v-else class="badge" :class="{ ok: e.status === 'ok', err: e.status === 'down' }">
            {{ { ok: 'работает', down: 'недоступен', pending: 'ожидает' }[e.status] || e.status }}
          </span>
          <span v-if="e.latency_ms" class="muted small"> {{ e.latency_ms }} мс</span>
        </td>
        <td class="muted small">{{ fmtDate(e.last_seen) }}</td>
        <td class="row" style="justify-content: flex-end">
          <button v-if="e.join_command" @click="joinFor = e">Команда установки</button>
          <button v-if="e.host" @click="check(e)">Проверить</button>
          <button v-if="e.host" @click="rejoin(e)" title="Новая команда установки, например для переезда на другой VPS">Переустановить</button>
          <button @click="toggle(e)">{{ e.enabled ? 'Выключить' : 'Включить' }}</button>
          <button class="danger" @click="del(e)">Удалить</button>
        </td>
      </tr>
      <tr v-if="!exits.length"><td colspan="6" class="muted">Выходов пока нет</td></tr>
    </table>
  </div>

  <div v-if="form" class="modal-bg" @click.self="form = null">
    <div class="modal">
      <h2>Новый выходной узел</h2>
      <label class="f"><span>Имя</span><input v-model="form.name" placeholder="Нидерланды-1" /></label>
      <label class="f"><span>Транспорт между входом и выходом</span>
        <select v-model="form.transport">
          <option v-for="(v, k) in transports" :key="k" :value="k">{{ v }}</option>
        </select>
      </label>
      <p v-if="form.transport === 'amneziawg'" class="muted small">Тот же протокол, что у клиентов: свои ключи и параметры маскировки для каждого выхода. Трафик идёт через ядро, без sing-box, поэтому это самый быстрый вариант. На выходе нужен KVM, на OpenVZ/LXC модуль ядра не загрузится.</p>
      <label class="f"><span>Порт на выходе (пусто — по умолчанию: 443 для VLESS, 8443 для Hysteria2, случайный для AmneziaWG)</span><input v-model.number="form.port" type="number" /></label>
      <label v-if="form.transport !== 'amneziawg'" class="f"><span>SNI (сайт для маскировки; пусто — по умолчанию)</span><input v-model="form.sni" placeholder="www.microsoft.com" /></label>
      <div class="row"><button class="primary" @click="create">Создать</button><button @click="form = null">Отмена</button></div>
    </div>
  </div>

  <div v-if="joinFor" class="modal-bg" @click.self="joinFor = null">
    <div class="modal">
      <h2>Установка выхода «{{ joinFor.name }}»</h2>
      <p>Выполните на новом VPS (Ubuntu 22.04/24.04 или Debian 12) под root:</p>
      <pre>{{ joinFor.join_command }}</pre>
      <p class="muted small">Команда одноразовая: после подключения выход появится в списке с адресом. Порт {{ joinFor.port }}/{{ joinFor.transport === 'vless_reality' ? 'tcp' : 'udp' }} на выходе должен быть открыт.</p>
      <div class="row"><button @click="copy(joinFor.join_command)">Скопировать</button><button @click="joinFor = null; load()">Готово</button></div>
    </div>
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { api, fmtDate, notify } from '../api'

const exits = ref([])
const transports = ref({})
const form = ref(null)
const joinFor = ref(null)
const NAMES = { vless_reality: 'VLESS + Reality', hysteria2: 'Hysteria2', amneziawg: 'AmneziaWG 3.1' }

async function load() {
  exits.value = await api('exits')
}
function openNew() {
  form.value = { name: '', transport: 'vless_reality', port: null, sni: '' }
}
async function create() {
  const body = { ...form.value }
  if (!body.port) delete body.port
  const e = await api('exits', { method: 'POST', body })
  form.value = null
  await load()
  joinFor.value = e
}
async function check(e) {
  const r = await api(`exits/${e.id}/check`, { method: 'POST' })
  notify(`${e.name}: ${r.status}${r.latency_ms ? ', ' + r.latency_ms + ' мс' : ''} — ${r.detail}`, r.status === 'ok' ? 'ok' : 'warn')
  await load()
}
async function rejoin(e) {
  if (!confirm(`Создать новую команду установки для «${e.name}»? Старый узел продолжит работать до переустановки.`)) return
  joinFor.value = await api(`exits/${e.id}/rejoin`, { method: 'POST' })
}
async function toggle(e) {
  await api(`exits/${e.id}`, { method: 'PATCH', body: { enabled: !e.enabled } })
  await load()
}
async function del(e) {
  if (!confirm(`Удалить выход «${e.name}»?`)) return
  await api(`exits/${e.id}`, { method: 'DELETE' })
  await load()
}
async function copy(t) {
  await navigator.clipboard.writeText(t)
  notify('Скопировано')
}
onMounted(async () => {
  transports.value = await api('exits/transports')
  await load()
})
</script>
