<template>
  <h1>Трафик</h1>

  <div class="card">
    <div class="row filters">
      <div class="seg">
        <button v-for="p in PERIODS" :key="p.id" :class="{ on: period === p.id }" @click="setPeriod(p.id)">{{ p.label }}</button>
      </div>
      <template v-if="period === 'custom'">
        <input v-model="from" type="date" :max="to" @change="load" />
        <span class="muted">—</span>
        <input v-model="to" type="date" :min="from" @change="load" />
      </template>
      <span class="spacer" />
      <div class="seg">
        <button :class="{ on: by === 'client' }" @click="by = 'client'; load()">Клиенты</button>
        <button :class="{ on: by === 'exit' }" @click="by = 'exit'; load()">Выходы</button>
      </div>
      <div class="seg">
        <button v-for="m in METRICS" :key="m.id" :class="{ on: metric === m.id }" @click="metric = m.id">{{ m.label }}</button>
      </div>
    </div>
  </div>

  <div class="grid tiles">
    <div class="card"><div class="muted small">Всего за период</div><div class="stat">{{ fmtBytes(totalAll) }}</div></div>
    <div class="card"><div class="muted small">Скачано {{ by === 'client' ? '(на устройства)' : '(из выходов)' }}</div><div class="stat">{{ fmtBytes(rep?.total_down || 0) }}</div></div>
    <div class="card"><div class="muted small">Отдано {{ by === 'client' ? '(с устройств)' : '(в выходы)' }}</div><div class="stat">{{ fmtBytes(rep?.total_up || 0) }}</div></div>
    <div class="card"><div class="muted small">Больше всего за {{ rep?.step === 'hour' ? 'час' : 'день' }}</div>
      <div class="stat">{{ peak ? fmtBytes(peak.value) : '—' }}</div>
      <div v-if="peak" class="muted small">{{ bucketLabel(peak.t, true) }}</div></div>
  </div>

  <div class="card">
    <div class="row" style="margin-bottom: 8px">
      <h2 style="margin: 0">{{ METRICS.find((m) => m.id === metric).title }} {{ by === 'client' ? 'по клиентам' : 'по выходам' }},
        по {{ rep?.step === 'hour' ? 'часам' : 'дням' }}</h2>
    </div>
    <div v-if="shown.length" class="legend">
      <span v-for="sr in shown" :key="sr.key" class="item"><i :style="{ background: sr.color }" />{{ sr.name }}</span>
    </div>
    <div ref="box" class="chart" @mouseleave="hover = null">
      <svg v-if="rep && width" :width="width" :height="H" role="img"
           :aria-label="`${METRICS.find((m) => m.id === metric).title}: ${fmtBytes(totalMetric)} за период`">
        <g class="grid-lines">
          <g v-for="t in yTicks" :key="t">
            <line :x1="ML" :x2="width - MR" :y1="y(t)" :y2="y(t)" />
            <text :x="ML - 8" :y="y(t) + 4" text-anchor="end">{{ fmtBytes(t) }}</text>
          </g>
        </g>
        <rect v-if="hover !== null" class="hover-band" :x="ML + hover * band" :y="MT" :width="band" :height="plotH" />
        <g v-for="(b, i) in bars" :key="i">
          <path v-for="seg in b" :key="seg.key" :d="seg.d" :fill="seg.color" />
        </g>
        <line class="axis" :x1="ML" :x2="width - MR" :y1="MT + plotH" :y2="MT + plotH" />
        <text v-for="i in xLabels" :key="'x' + i" class="xl" :x="ML + i * band + band / 2" :y="H - 8" text-anchor="middle">{{ bucketLabel(rep.buckets[i]) }}</text>
        <rect v-for="(t, i) in rep.buckets" :key="'h' + i" class="hit" :x="ML + i * band" :y="MT" :width="band" :height="plotH"
              @mouseenter="hover = i" @mousemove="moveTip" />
      </svg>
      <div v-if="rep && !rep.series.length" class="empty muted">За этот период данных нет. Трафик собирается раз в минуту, начиная с версии 0.13.0.</div>
      <div v-if="hover !== null && tip" class="tip" :style="{ left: tip.x + 'px', top: tip.y + 'px' }">
        <div class="tip-h">{{ bucketLabel(rep.buckets[hover], true) }}</div>
        <div v-for="r in tipRows" :key="r.key" class="tip-r"><i :style="{ background: r.color }" /><span>{{ r.name }}</span><b>{{ fmtBytes(r.v) }}</b></div>
        <div class="tip-r tip-t"><span>Всего</span><b>{{ fmtBytes(tipRows.reduce((a, r) => a + r.v, 0)) }}</b></div>
      </div>
    </div>
  </div>

  <div class="card">
    <h2>{{ by === 'client' ? 'Клиенты' : 'Выходы' }} за период</h2>
    <table v-if="rep && rep.series.length">
      <tr><th>{{ by === 'client' ? 'Клиент' : 'Выход' }}</th><th class="num">Скачано</th><th class="num">Отдано</th><th class="num">Всего</th><th style="width: 30%">Доля</th></tr>
      <tr v-for="sr in rep.series" :key="sr.id">
        <td><i class="sw" :style="{ background: colorOf(sr.id) }" />{{ sr.name }}</td>
        <td class="num">{{ fmtBytes(sr.total_down) }}</td>
        <td class="num">{{ fmtBytes(sr.total_up) }}</td>
        <td class="num"><b>{{ fmtBytes(sr.total_down + sr.total_up) }}</b></td>
        <td><div class="share"><div :style="{ width: pct(sr) + '%', background: colorOf(sr.id) }" /></div>
          <span class="muted small">{{ pct(sr).toFixed(pct(sr) < 10 ? 1 : 0) }}%</span></td>
      </tr>
    </table>
    <p v-else class="muted small">Нет данных.</p>
    <p class="muted small">{{ by === 'client'
      ? 'Считается всё, что прошло через VPN-подключение устройства: и напрямую, и через выходы.'
      : 'Считается всё, что прошло по каналу до выхода, вместе со служебными заголовками и проверками доступности.' }}
      Данные хранятся 400 дней.</p>
  </div>
</template>

<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { api } from '../api'

const PERIODS = [
  { id: '24h', label: '24 часа' }, { id: '7d', label: '7 дней' }, { id: '30d', label: '30 дней' },
  { id: 'month', label: 'Этот месяц' }, { id: '90d', label: '90 дней' }, { id: 'custom', label: 'Свой период' },
]
const METRICS = [
  { id: 'total', label: 'Всего', title: 'Трафик' },
  { id: 'down', label: 'Скачано', title: 'Скачано' },
  { id: 'up', label: 'Отдано', title: 'Отдано' },
]
const SLOTS = 6 // categorical slots in fixed order; the rest fold into «Остальные»
const H = 280, MT = 12, MB = 28, ML = 72, MR = 8

const period = ref('7d')
const by = ref('client')
const metric = ref('total')
const from = ref(isoDay(new Date(Date.now() - 6 * 86400e3)))
const to = ref(isoDay(new Date()))
const rep = ref(null)
const box = ref(null)
const width = ref(0)
const hover = ref(null)
const tip = ref(null)
let ro = null
let timer = null

function isoDay(d) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}
function midnight(d) { return new Date(d.getFullYear(), d.getMonth(), d.getDate()) }

function range() {
  const now = new Date()
  const tomorrow = new Date(midnight(now).getTime() + 86400e3)
  const days = (n) => [new Date(midnight(now).getTime() - (n - 1) * 86400e3), tomorrow, 'day']
  switch (period.value) {
    case '24h': {
      const end = Math.ceil(now.getTime() / 3600e3) * 3600e3
      return [new Date(end - 24 * 3600e3), new Date(end), 'hour']
    }
    case '7d': return days(7)
    case '30d': return days(30)
    case '90d': return days(90)
    case 'month': return [new Date(now.getFullYear(), now.getMonth(), 1), tomorrow, 'day']
    default: {
      const a = new Date(from.value + 'T00:00'), b = new Date(new Date(to.value + 'T00:00').getTime() + 86400e3)
      return [a, b, (b - a) <= 2 * 86400e3 ? 'hour' : 'day']
    }
  }
}

async function load() {
  const [a, b, step] = range()
  if (!(b > a)) return
  const q = new URLSearchParams({ start: Math.floor(a / 1000), end: Math.floor(b / 1000), by: by.value, step,
    tz: new Date().getTimezoneOffset() })
  rep.value = await api('traffic?' + q)
}
function setPeriod(p) { period.value = p; load() }

// ---------------------------------------------------------------- data

function val(sr, i) {
  return metric.value === 'up' ? sr.up[i] : metric.value === 'down' ? sr.down[i] : sr.up[i] + sr.down[i]
}
// colour follows the entity, never its rank in the period: the slot comes from the all-time order (rep.rank),
// so a client keeps its colour on every period; the all-time top SLOTS get colours, the rest are «Остальные»
const colorIndex = computed(() => {
  const m = new Map()
  ;(rep.value?.rank || []).slice(0, SLOTS).forEach((id, i) => m.set(id, i))
  return m
})
function colorOf(id) {
  const i = colorIndex.value.get(id)
  return i === undefined ? 'var(--s-other)' : `var(--s${i + 1})`
}
// what the chart stacks: entities with a colour (in slot order, so stacks keep their order too) + «Остальные»
const shown = computed(() => {
  const s = rep.value?.series || []
  const coloured = s.filter((sr) => colorIndex.value.has(sr.id))
    .sort((a, b) => colorIndex.value.get(a.id) - colorIndex.value.get(b.id))
  const out = coloured.map((sr) => ({ key: sr.id, name: sr.name, color: colorOf(sr.id),
    values: rep.value.buckets.map((_, i) => val(sr, i)) }))
  const rest = s.filter((sr) => !colorIndex.value.has(sr.id))
  if (rest.length) {
    out.push({ key: 'other', name: `Остальные (${rest.length})`, color: 'var(--s-other)',
      values: rep.value.buckets.map((_, i) => rest.reduce((a, sr) => a + val(sr, i), 0)) })
  }
  return out
})
const sums = computed(() => (rep.value?.buckets || []).map((_, i) => shown.value.reduce((a, sr) => a + sr.values[i], 0)))
const totalAll = computed(() => (rep.value?.total_up || 0) + (rep.value?.total_down || 0))
const totalMetric = computed(() => sums.value.reduce((a, b) => a + b, 0))
const peak = computed(() => {
  let best = null
  sums.value.forEach((v, i) => { if (v > 0 && (!best || v > best.value)) best = { value: v, t: rep.value.buckets[i] } })
  return best
})
function pct(sr) { return totalAll.value ? (sr.total_up + sr.total_down) / totalAll.value * 100 : 0 }

// ---------------------------------------------------------------- chart geometry

const plotH = H - MT - MB
const band = computed(() => rep.value ? (width.value - ML - MR) / Math.max(rep.value.buckets.length, 1) : 0)
const yMax = computed(() => niceMax(Math.max(...sums.value, 1)))
function y(v) { return MT + plotH - (v / yMax.value) * plotH }
const yTicks = computed(() => [0, 1, 2, 3, 4].map((k) => (yMax.value / 4) * k))

function niceMax(v) {
  // round the top up to a pleasant number in the unit it is shown in (1024-based)
  const k = Math.min(Math.floor(Math.log(v) / Math.log(1024)), 4)
  const u = 1024 ** Math.max(k, 0)
  const x = v / u
  const p = 10 ** Math.floor(Math.log10(x))
  const n = [1, 2, 2.5, 4, 5, 8, 10].find((m) => m * p >= x) * p
  return n * u
}

function topRounded(x, yTop, w, h, r) {
  r = Math.min(r, w / 2, h)
  return `M${x},${yTop + h}V${yTop + r}Q${x},${yTop} ${x + r},${yTop}H${x + w - r}Q${x + w},${yTop} ${x + w},${yTop + r}V${yTop + h}Z`
}
const bars = computed(() => {
  if (!rep.value) return []
  const bw = Math.max(2, Math.min(band.value * 0.68, 36))
  return rep.value.buckets.map((_, i) => {
    const x = ML + i * band.value + (band.value - bw) / 2
    let base = MT + plotH
    const segs = []
    const live = shown.value.filter((sr) => sr.values[i] > 0)
    live.forEach((sr, j) => {
      const h = (sr.values[i] / yMax.value) * plotH
      const top = j === live.length - 1
      const gap = top ? 0 : 2 // 2px surface gap between stacked segments
      const hh = Math.max(h - gap, h > 0 ? 1 : 0)
      const yTop = base - h + (top ? 0 : gap)
      segs.push({ key: sr.key, color: sr.color,
        d: top ? topRounded(x, base - h, bw, h, 4) : `M${x},${yTop}h${bw}v${hh}h${-bw}Z` })
      base -= h
    })
    return segs
  })
})
const xLabels = computed(() => {
  if (!rep.value) return []
  const n = rep.value.buckets.length
  const every = Math.max(1, Math.ceil(n / Math.max(1, Math.floor((width.value - ML - MR) / 64))))
  return Array.from({ length: n }, (_, i) => i).filter((i) => i % every === 0)
})

const tipRows = computed(() => hover.value === null ? [] : shown.value
  .map((sr) => ({ key: sr.key, name: sr.name, color: sr.color, v: sr.values[hover.value] }))
  .filter((r) => r.v > 0).reverse())

function moveTip(ev) {
  const r = box.value.getBoundingClientRect()
  const x = ev.clientX - r.left, yy = ev.clientY - r.top
  tip.value = { x: x > r.width - 240 ? x - 232 : x + 14, y: Math.max(0, yy - 20) }
}

// ---------------------------------------------------------------- formatting

const UNITS = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ']
function fmtBytes(v) {
  if (!v) return '0'
  const k = Math.min(Math.floor(Math.log(v) / Math.log(1024)), UNITS.length - 1)
  const x = v / 1024 ** k
  return `${x.toFixed(x < 10 && k > 0 ? 1 : 0).replace('.', ',')} ${UNITS[k]}`
}
const MONTHS = ['янв', 'фев', 'мар', 'апр', 'мая', 'июн', 'июл', 'авг', 'сен', 'окт', 'ноя', 'дек']
function bucketLabel(t, long = false) {
  const d = new Date(t * 1000)
  const day = `${d.getDate()} ${MONTHS[d.getMonth()]}`
  if (rep.value?.step === 'hour') {
    const hh = `${String(d.getHours()).padStart(2, '0')}:00`
    return long ? `${day}, ${hh}–${String((d.getHours() + 1) % 24).padStart(2, '0')}:00` : hh
  }
  return long ? `${day} ${d.getFullYear()}` : day
}

onMounted(async () => {
  await load()
  await nextTick()
  ro = new ResizeObserver(() => { width.value = box.value?.clientWidth || 0 })
  if (box.value) { ro.observe(box.value); width.value = box.value.clientWidth }
  timer = setInterval(load, 60000)
})
onUnmounted(() => { ro?.disconnect(); clearInterval(timer) })
</script>

<style scoped>
/* categorical slots: the reference data-viz palette, light and dark steps (validated) */
.chart, .legend, table {
  --s1: #257de0; --s2: #f47230; --s3: #00b894; --s4: #f2a600; --s5: #ee7fac; --s6: #008a17; --s-other: #a3aab8;
}
@media (prefers-color-scheme: dark) {
  .chart, .legend, table {
    --s1: #338ced; --s2: #e76624; --s3: #00a888; --s4: #d28e05; --s5: #e24d8b; --s6: #0aac23; --s-other: #5c6474;
  }
}
.filters { gap: 12px; }
.seg { display: inline-flex; }
.seg button { border-radius: 0; margin-left: -1px; }
.seg button:first-child { border-radius: 6px 0 0 6px; margin-left: 0; }
.seg button:last-child { border-radius: 0 6px 6px 0; }
.seg button.on { background: var(--accent-soft); color: var(--accent); border-color: var(--accent); position: relative; z-index: 1; }
.tiles { margin-bottom: 0; }
.tiles .card { margin-bottom: 16px; }
.legend { display: flex; flex-wrap: wrap; gap: 4px 16px; margin-bottom: 8px; font-size: 12px; }
.legend .item { display: inline-flex; align-items: center; gap: 6px; }
.legend i, .sw, .tip-r i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; flex-shrink: 0; }
.sw { margin-right: 8px; vertical-align: -1px; }
.chart { position: relative; min-height: 120px; }
.chart svg { display: block; }
.grid-lines line { stroke: var(--line); stroke-width: 1; }
.grid-lines text, .xl { fill: var(--muted); font-size: 11px; }
.axis { stroke: var(--muted); stroke-width: 1; opacity: 0.6; }
.hover-band { fill: var(--text); opacity: 0.05; }
.hit { fill: transparent; }
.empty { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; text-align: center; padding: 16px; }
.tip { position: absolute; pointer-events: none; background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
  padding: 8px 10px; font-size: 12px; min-width: 200px; box-shadow: 0 4px 16px rgba(0, 0, 0, .12); z-index: 2; }
.tip-h { font-weight: 600; margin-bottom: 4px; }
.tip-r { display: flex; align-items: center; gap: 6px; padding: 1px 0; }
.tip-r span { flex: 1; color: var(--text); }
.tip-r b { font-weight: 600; font-variant-numeric: tabular-nums; }
.tip-t { border-top: 1px solid var(--line); margin-top: 4px; padding-top: 4px; }
.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.share { display: inline-block; width: calc(100% - 56px); height: 6px; background: var(--bg); border-radius: 3px; vertical-align: middle; margin-right: 8px; overflow: hidden; }
.share div { height: 100%; border-radius: 3px; }
</style>
