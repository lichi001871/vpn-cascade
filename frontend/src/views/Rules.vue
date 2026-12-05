<template>
  <div class="row"><h1>Маршруты</h1><span class="spacer" /><button class="primary" @click="openNew">Добавить правило</button></div>
  <p class="muted">Всё, что не попало в правила, идёт напрямую с входного узла. Если адрес есть в нескольких правилах, действует правило с меньшим приоритетом.</p>

  <div class="card">
    <table>
      <tr><th>Приор.</th><th>Название</th><th>Что</th><th>Куда</th><th></th></tr>
      <tr v-for="r in rules" :key="r.id" :style="{ opacity: r.enabled ? 1 : 0.5 }">
        <td>{{ r.priority }}</td>
        <td>{{ r.name }}<div v-if="r.kind === 'list'" class="muted small">обновлён {{ fmtDate(r.list_updated) }}</div></td>
        <td class="small">{{ kinds[r.kind] }}: {{ r.domains }} доменов, {{ r.nets }} подсетей</td>
        <td>
          <span v-if="r.auto_target"><s class="muted">{{ targetLabel(r.target, exits) }}</s><br />
            <span class="badge warn" title="Переключено монитором">{{ targetLabel(r.auto_target, exits) }}</span></span>
          <span v-else>{{ targetLabel(r.target, exits) }}</span>
        </td>
        <td class="row" style="justify-content: flex-end">
          <button @click="edit(r)">Изменить</button>
          <button v-if="r.kind === 'list'" @click="refresh(r)">Обновить список</button>
          <button v-if="r.auto_target" @click="resetAuto(r)">Вернуть</button>
          <button class="danger" @click="del(r)">Удалить</button>
        </td>
      </tr>
      <tr v-if="!rules.length"><td colspan="5" class="muted">Правил пока нет: весь трафик идёт напрямую</td></tr>
    </table>
  </div>

  <div v-if="form" class="modal-bg" @click.self="form = null">
    <div class="modal">
      <h2>{{ form.id ? 'Правило' : 'Новое правило' }}</h2>
      <label class="f"><span>Название</span><input v-model="form.name" /></label>
      <div class="row">
        <label class="f" style="flex: 1"><span>Тип</span>
          <select v-model="form.kind"><option v-for="(v, k) in kinds" :key="k" :value="k">{{ v }}</option></select>
        </label>
        <label class="f" style="flex: 1"><span>Куда направить</span>
          <select v-model="form.target">
            <option value="direct">Напрямую</option>
            <option v-for="e in exits" :key="e.id" :value="'exit:' + e.id">Выход: {{ e.name }}</option>
            <option value="block">Блокировать</option>
          </select>
        </label>
        <label class="f" style="width: 90px"><span>Приоритет</span><input v-model.number="form.priority" type="number" /></label>
      </div>
      <label v-if="form.kind === 'domain'" class="f"><span>Домены, по одному в строке (поддомены включаются автоматически)</span>
        <textarea v-model="form.value" rows="8" placeholder="youtube.com&#10;googlevideo.com"></textarea></label>
      <label v-if="form.kind === 'cidr'" class="f"><span>Подсети IPv4, по одной в строке</span>
        <textarea v-model="form.value" rows="8" placeholder="149.154.160.0/20"></textarea></label>
      <template v-if="form.kind === 'list'">
        <label class="f"><span>Адрес списка (домены и/или подсети, обновляется раз в 12 часов)</span><input v-model="form.list_url" /></label>
        <div class="small muted" style="margin-bottom: 10px">Готовые списки:
          <a v-for="p in presets" :key="p.url" href="#" style="display: block" @click.prevent="usePreset(p)">{{ p.name }}</a>
        </div>
      </template>
      <label class="row" style="margin-bottom: 12px"><input v-model="form.enabled" type="checkbox" /> включено</label>
      <div class="row"><button class="primary" @click="save">Сохранить</button><button @click="form = null">Отмена</button></div>
    </div>
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { api, fmtDate, targetLabel } from '../api'

const kinds = { domain: 'Домены', cidr: 'Подсети', list: 'Список по ссылке' }
const rules = ref([])
const exits = ref([])
const presets = ref([])
const form = ref(null)

async function load() {
  ;[rules.value, exits.value] = await Promise.all([api('rules'), api('exits')])
}
function openNew() {
  form.value = { name: '', kind: 'domain', value: '', list_url: '', target: exits.value[0] ? 'exit:' + exits.value[0].id : 'direct', priority: 100, enabled: true }
}
function edit(r) {
  form.value = { ...r }
}
function usePreset(p) {
  form.value.list_url = p.url
  if (!form.value.name) form.value.name = p.name.replace(/^[^:]+:\s*/, '')
}
async function save() {
  const f = form.value
  const body = { name: f.name, kind: f.kind, value: f.value, list_url: f.list_url, target: f.target, priority: f.priority, enabled: f.enabled }
  if (f.id) await api(`rules/${f.id}`, { method: 'PUT', body })
  else await api('rules', { method: 'POST', body })
  form.value = null
  await load()
}
async function refresh(r) {
  await api(`rules/${r.id}/refresh`, { method: 'POST' })
  await load()
}
async function resetAuto(r) {
  await api(`rules/${r.id}/reset-auto`, { method: 'POST' })
  await load()
}
async function del(r) {
  if (!confirm(`Удалить правило «${r.name}»?`)) return
  await api(`rules/${r.id}`, { method: 'DELETE' })
  await load()
}
onMounted(async () => {
  presets.value = await api('lists/presets')
  await load()
})
</script>
