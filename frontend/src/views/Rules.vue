<template>
  <div class="row"><h1>Маршруты</h1><span class="spacer" /><button class="primary" @click="openNew">Добавить правило</button></div>
  <p class="muted">Всё, что не попало в правила, идёт напрямую с входного узла или через выход с опцией «Весь трафик через этот выход». Если адрес есть в нескольких правилах, действует правило с меньшим приоритетом. Российские сайты идут напрямую, даже если попали в список подсетей (Настройки → «Российские сайты всегда напрямую»).</p>

  <div class="card">
    <table>
      <tr><th>Приор.</th><th>Название</th><th>Что</th><th>Куда</th><th></th></tr>
      <tr v-for="r in rules" :key="r.id" :style="{ opacity: r.enabled ? 1 : 0.5 }">
        <td>{{ r.priority }}</td>
        <td>{{ r.name }}<div v-if="r.kind === 'list'" class="muted small">{{ listSource(r) }}<br />обновлён {{ fmtDate(r.list_updated) }}</div></td>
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
        <label class="f"><span>Ссылки на списки, по одной в строке (домены и/или подсети; обновляются раз в 12 часов и объединяются)</span>
          <textarea v-model="form.list_url" rows="4" style="width: 100%; font-family: monospace; font-size: 12px" placeholder="https://…"></textarea></label>

        <div class="card" style="margin-bottom: 10px">
          <div class="row">
            <b>iplist.opencck.org</b><span class="spacer" />
            <button v-if="!ipl.open" @click="openIplist">Выбрать группы и сайты</button>
            <button v-else @click="ipl.open = false">Скрыть</button>
          </div>
          <template v-if="ipl.open">
            <p v-if="ipl.loading" class="muted small">Загрузка каталога…</p>
            <p v-else-if="ipl.error" class="err small">{{ ipl.error }}</p>
            <template v-else>
              <p class="muted small" style="margin: 6px 0">Группы — сразу все сайты группы:</p>
              <div class="row" style="gap: 4px 10px">
                <label v-for="(sites, g) in ipl.groups" :key="g" class="small" style="cursor: pointer">
                  <input type="checkbox" :value="g" v-model="ipl.selGroups" /> {{ g }} <span class="muted">({{ sites.length }})</span>
                </label>
              </div>
              <p class="muted small" style="margin: 10px 0 4px">Или отдельные сайты:</p>
              <input v-model="ipl.q" placeholder="поиск: instagram, chatgpt, x.com…" style="width: 100%" />
              <div v-if="ipl.q.trim()" style="max-height: 160px; overflow: auto; margin-top: 4px">
                <label v-for="s in iplFound" :key="s.site" class="small" style="display: block; cursor: pointer">
                  <input type="checkbox" :value="s.site" v-model="ipl.selSites" /> {{ s.site }} <span class="muted">— {{ s.group }}</span>
                </label>
                <p v-if="!iplFound.length" class="muted small">Ничего не найдено</p>
              </div>
              <p v-if="ipl.selSites.length" class="small" style="margin: 6px 0">Сайты: {{ ipl.selSites.join(', ') }}</p>
              <div class="row" style="margin-top: 8px">
                <button class="primary" :disabled="!ipl.selGroups.length && !ipl.selSites.length" @click="addIplist">Добавить ссылки</button>
                <span class="muted small">Для каждого выбора добавятся две ссылки: домены и подсети IPv4.</span>
              </div>
            </template>
          </template>
        </div>

        <div class="small muted" style="margin-bottom: 10px">Другие готовые списки:
          <a v-for="p in presets" :key="p.url" href="#" style="display: block" @click.prevent="usePreset(p)">{{ p.name }}</a>
        </div>
      </template>
      <label class="row" style="margin-bottom: 12px"><input v-model="form.enabled" type="checkbox" /> включено</label>
      <div class="row"><button class="primary" @click="save">Сохранить</button><button @click="form = null">Отмена</button></div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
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
function addUrls(urls) {
  const have = (form.value.list_url || '').split(/\s+/).filter(Boolean)
  for (const u of urls) if (!have.includes(u)) have.push(u)
  form.value.list_url = have.join('\n')
}
function usePreset(p) {
  addUrls([p.url])
  if (!form.value.name) form.value.name = p.name.replace(/^[^:]+:\s*/, '')
}

// iplist.opencck.org picker
const ipl = ref({ open: false, loading: false, error: '', groups: {}, q: '', selGroups: [], selSites: [] })
const iplFound = computed(() => {
  const q = ipl.value.q.trim().toLowerCase()
  if (!q) return []
  const out = []
  for (const [g, sites] of Object.entries(ipl.value.groups))
    for (const s of sites) if (s.toLowerCase().includes(q) || g.includes(q)) out.push({ site: s, group: g })
  return out.slice(0, 100)
})
async function openIplist() {
  ipl.value.open = true
  if (Object.keys(ipl.value.groups).length) return
  ipl.value.loading = true
  ipl.value.error = ''
  try {
    ipl.value.groups = (await api('lists/iplist')).groups
  } catch (e) {
    ipl.value.error = e.message
  } finally {
    ipl.value.loading = false
  }
}
async function addIplist() {
  const { selGroups, selSites } = ipl.value
  const r = await api('lists/iplist/urls', { method: 'POST', body: { groups: selGroups, sites: selSites } })
  addUrls(r.list_url.split(/\s+/).filter(Boolean))
  if (!form.value.name) form.value.name = [...selGroups, ...selSites].join(', ')
  ipl.value.selGroups = []
  ipl.value.selSites = []
  ipl.value.q = ''
}
// short description of where a list rule comes from
function listSource(r) {
  const parts = []
  for (const u of (r.list_url || '').split(/\s+/).filter(Boolean)) {
    try {
      const url = new URL(u)
      if (url.hostname === 'iplist.opencck.org') {
        const v = url.searchParams.get('group') || url.searchParams.get('site')
        if (v && !parts.includes('iplist: ' + v)) parts.push('iplist: ' + v)
      } else if (!parts.includes(url.hostname)) parts.push(url.hostname)
    } catch {}
  }
  return parts.join(', ')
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
