<template>
  <div class="row"><h1>Мониторинг сервисов</h1><span class="spacer" /><button class="primary" @click="openNew">Добавить монитор</button></div>
  <p class="muted">Узел проверяет сервис напрямую. Если две проверки подряд неудачны, связанное правило переключается на запасную цель; после трёх удачных — возвращается.</p>

  <div class="card">
    <table>
      <tr><th>Сервис</th><th>Состояние</th><th>Правило → запасная цель</th><th>Последняя проверка</th><th></th></tr>
      <tr v-for="m in monitors" :key="m.id" :style="{ opacity: m.enabled ? 1 : 0.5 }">
        <td>{{ m.name }}<div class="muted small">{{ m.url }}</div></td>
        <td><span class="badge" :class="{ ok: m.state === 'ok', err: m.state === 'blocked', warn: m.state === 'slow' }">{{ states[m.state] || m.state }}</span></td>
        <td class="small">{{ ruleName(m.rule_id) }} → {{ targetLabel(m.fallback_target, exits) }}<span v-if="!m.auto_switch" class="muted"> (без переключения)</span></td>
        <td class="small">{{ fmtDate(m.last_check) }}<div class="muted">{{ m.last_detail }}</div></td>
        <td class="row" style="justify-content: flex-end">
          <button @click="run(m)">Проверить</button>
          <button @click="form = { ...m }">Изменить</button>
          <button class="danger" @click="del(m)">Удалить</button>
        </td>
      </tr>
      <tr v-if="!monitors.length"><td colspan="5" class="muted">Мониторов нет</td></tr>
    </table>
  </div>

  <div v-if="form" class="modal-bg" @click.self="form = null">
    <div class="modal">
      <h2>{{ form.id ? 'Монитор' : 'Новый монитор' }}</h2>
      <label class="f"><span>Название</span><input v-model="form.name" placeholder="YouTube" /></label>
      <label class="f"><span>URL для проверки (лучше файл или страница от 100 КБ, если проверяете скорость)</span>
        <input v-model="form.url" placeholder="https://www.youtube.com/" /></label>
      <div class="row">
        <label class="f" style="flex: 1"><span>Правило</span>
          <select v-model="form.rule_id"><option :value="null">— только наблюдать —</option>
            <option v-for="r in rules" :key="r.id" :value="r.id">{{ r.name }}</option></select>
        </label>
        <label class="f" style="flex: 1"><span>Запасная цель</span>
          <select v-model="form.fallback_target"><option value="">—</option>
            <option v-for="e in exits" :key="e.id" :value="'exit:' + e.id">Выход: {{ e.name }}</option></select>
        </label>
      </div>
      <div class="row">
        <label class="f" style="flex: 1"><span>Интервал, сек</span><input v-model.number="form.interval_s" type="number" min="60" /></label>
        <label class="f" style="flex: 1"><span>Мин. скорость, КБ/с (0 — не проверять)</span><input v-model.number="form.min_speed_kbps" type="number" min="0" /></label>
      </div>
      <label class="row"><input v-model="form.auto_switch" type="checkbox" /> переключать правило автоматически</label>
      <label class="row" style="margin: 6px 0 12px"><input v-model="form.enabled" type="checkbox" /> включён</label>
      <div class="row"><button class="primary" @click="save">Сохранить</button><button @click="form = null">Отмена</button></div>
    </div>
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { api, fmtDate, notify, targetLabel } from '../api'

const states = { ok: 'доступен', blocked: 'заблокирован', slow: 'замедлен', unknown: 'нет данных' }
const monitors = ref([])
const rules = ref([])
const exits = ref([])
const form = ref(null)
const fields = ['name', 'url', 'rule_id', 'fallback_target', 'interval_s', 'min_speed_kbps', 'auto_switch', 'enabled']

async function load() {
  ;[monitors.value, rules.value, exits.value] = await Promise.all([api('monitors'), api('rules'), api('exits')])
}
function ruleName(id) {
  const r = rules.value.find((x) => x.id === id)
  return r ? r.name : '—'
}
function openNew() {
  form.value = { name: '', url: 'https://', rule_id: null, fallback_target: exits.value[0] ? 'exit:' + exits.value[0].id : '', interval_s: 300, min_speed_kbps: 0, auto_switch: true, enabled: true }
}
async function save() {
  const body = Object.fromEntries(fields.map((k) => [k, form.value[k]]))
  if (form.value.id) await api(`monitors/${form.value.id}`, { method: 'PUT', body })
  else await api('monitors', { method: 'POST', body })
  form.value = null
  await load()
}
async function run(m) {
  const r = await api(`monitors/${m.id}/run`, { method: 'POST' })
  notify(`${m.name}: ${states[r.state]} — ${r.last_detail}`, r.state === 'ok' ? 'ok' : 'warn')
  await load()
}
async function del(m) {
  if (!confirm(`Удалить монитор «${m.name}»?`)) return
  await api(`monitors/${m.id}`, { method: 'DELETE' })
  await load()
}
onMounted(load)
</script>
