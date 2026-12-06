<template>
  <div class="card">
    <div class="row" style="margin-bottom: 12px">
      <h2 style="margin: 0">Сервер входного узла</h2><span class="spacer" />
      <div class="seg">
        <button v-for="p in PERIODS" :key="p.id" :class="{ on: period === p.id }" @click="period = p.id; load()">{{ p.label }}</button>
      </div>
    </div>

    <p v-if="data && !now" class="muted small">Нагрузка доступна только на сервере (Linux).</p>
    <div v-if="now" class="grid meters">
      <div class="meter">
        <div class="muted small">Процессор · {{ now.cores }} {{ plural(now.cores, 'ядро', 'ядра', 'ядер') }}</div>
        <div class="stat">{{ now.cpu === null ? '—' : fmtPct(now.cpu) }}</div>
        <div class="bar"><div :class="level(now.cpu || 0)" :style="{ width: Math.min(100, now.cpu || 0) + '%' }" /></div>
        <div class="muted small">Средняя нагрузка: {{ now.load.map((x) => x.toFixed(2).replace('.', ',')).join(' · ') }}
          <span title="за 1, 5 и 15 минут; больше числа ядер — процессору не хватает" class="hint">?</span></div>
      </div>
      <div class="meter">
        <div class="muted small">Оперативная память</div>
        <div class="stat">{{ fmtPct(pct(now.mem_used, now.mem_total)) }}</div>
        <div class="bar"><div :class="level(pct(now.mem_used, now.mem_total))" :style="{ width: Math.min(100, pct(now.mem_used, now.mem_total)) + '%' }" /></div>
        <div class="muted small">{{ fmtBytes(now.mem_used) }} из {{ fmtBytes(now.mem_total) }}<template v-if="now.swap_total">
          · подкачка {{ fmtBytes(now.swap_used) }} из {{ fmtBytes(now.swap_total) }}</template></div>
      </div>
      <div class="meter">
        <div class="muted small">Диск</div>
        <div class="stat">{{ fmtPct(pct(now.disk_used, now.disk_total)) }}</div>
        <div class="bar"><div :class="level(pct(now.disk_used, now.disk_total))" :style="{ width: Math.min(100, pct(now.disk_used, now.disk_total)) + '%' }" /></div>
        <div class="muted small">{{ fmtBytes(now.disk_used) }} из {{ fmtBytes(now.disk_total) }} · свободно {{ fmtBytes(now.disk_free) }}</div>
      </div>
      <div class="meter">
        <div class="muted small">Работает без перезагрузки</div>
        <div class="stat">{{ fmtUptime(now.uptime) }}</div>
      </div>
    </div>

    <div v-if="points.length" class="legend">
      <span v-for="sr in SERIES" :key="sr.key" class="item"><i :style="{ background: sr.color }" />{{ sr.name }}</span>
      <span class="muted small">— средние за {{ stepLabel }}</span>
    </div>
    <div ref="box" class="chart" @mouseleave="hover = null" @mousemove="move">
      <svg v-if="width && points.length" :width="width" :height="H" role="img" aria-label="Нагрузка на процессор, память и диск, %">
        <g class="grid-lines">
          <g v-for="t in [0, 25, 50, 75, 100]" :key="t">
            <line :x1="ML" :x2="width - MR" :y1="y(t)" :y2="y(t)" />
            <text :x="ML - 6" :y="y(t) + 4" text-anchor="end">{{ t }}%</text>
          </g>
        </g>
        <text v-for="i in xTicks" :key="'x' + i" class="xl" :x="x(i)" :y="H - 6" text-anchor="middle">{{ tickLabel(i) }}</text>
        <path v-for="sr in SERIES" :key="sr.key" :d="paths[sr.key]" :stroke="sr.color" class="ln" />
        <!-- direct labels at the right end -->
        <text v-for="l in endLabels" :key="'l' + l.key" class="end" :x="width - MR + 6" :y="l.y + 4">{{ l.name }}</text>
        <g v-if="hover !== null">
          <line class="cross" :x1="x(hover)" :x2="x(hover)" :y1="MT" :y2="MT + plotH" />
          <circle v-for="sr in SERIES" :key="'c' + sr.key" :cx="x(hover)" :cy="y(points[hover][sr.key])" r="4"
                  :fill="sr.color" class="dot" />
        </g>
      </svg>
      <div v-if="data && !points.length && now" class="muted small empty">История появится через несколько минут: значения записываются раз в минуту.</div>
      <div v-if="hover !== null" class="tip" :style="{ left: tipX + 'px', top: '8px' }">
        <div class="tip-h">{{ fullLabel(points[hover].t) }}</div>
        <div v-for="sr in SERIES" :key="sr.key" class="tip-r"><i :style="{ background: sr.color }" /><span>{{ sr.name }}</span>
          <b>{{ fmtPct(points[hover][sr.key]) }}</b></div>
        <div class="tip-r muted"><span>Пик процессора</span><b>{{ fmtPct(points[hover].cpu_max) }}</b></div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { api, fmtBytes } from '../api'

const PERIODS = [{ id: '24h', label: '24 часа' }, { id: '7d', label: '7 дней' }, { id: '30d', label: '30 дней' }]
// first three slots of the validated categorical palette (they pass all-pairs too)
const SERIES = [
  { key: 'cpu', name: 'Процессор', color: 'var(--s1)' },
  { key: 'mem', name: 'Память', color: 'var(--s2)' },
  { key: 'disk', name: 'Диск', color: 'var(--s3)' },
]
const H = 220, MT = 10, MB = 24, ML = 44, MR = 78
const plotH = H - MT - MB

function level(v) { return v >= 95 ? 'crit' : v >= 80 ? 'high' : '' }

const period = ref('24h')
const data = ref(null)
const box = ref(null)
const width = ref(0)
const hover = ref(null)
const tipX = ref(0)
let ro = null
let timer = null

const now = computed(() => data.value?.now || null)
const points = computed(() => data.value?.history.points || [])
const stepLabel = computed(() => ({ 300: '5 минут', 3600: 'час', 14400: '4 часа' })[data.value?.history.step] || '')

async function load() { data.value = await api('server?period=' + period.value) }

function pct(a, b) { return b ? a / b * 100 : 0 }
function fmtPct(v) { return `${(v ?? 0).toFixed(v < 10 ? 1 : 0).replace('.', ',')}%` }
function plural(n, one, few, many) {
  const m10 = n % 10, m100 = n % 100
  return m10 === 1 && m100 !== 11 ? one : m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14) ? few : many
}
function fmtUptime(s) {
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), mm = Math.floor((s % 3600) / 60)
  return d ? `${d} д ${hh} ч` : hh ? `${hh} ч ${mm} мин` : `${mm} мин`
}

// time axis spans the whole period, so gaps (panel stopped) show as gaps
const t0 = computed(() => data.value?.history.start || 0)
const t1 = computed(() => data.value?.history.end || 1)
function x(i) { return ML + ((points.value[i].t - t0.value) / (t1.value - t0.value)) * (width.value - ML - MR) }
function y(v) { return MT + plotH - (Math.min(100, v) / 100) * plotH }
const paths = computed(() => {
  const out = {}
  const step = data.value?.history.step || 300
  for (const sr of SERIES) {
    let d = ''
    points.value.forEach((p, i) => {
      const gap = i === 0 || p.t - points.value[i - 1].t > step * 1.5
      d += `${gap ? 'M' : 'L'}${x(i).toFixed(1)},${y(p[sr.key]).toFixed(1)}`
    })
    out[sr.key] = d
  }
  return out
})
const endLabels = computed(() => {
  if (!points.value.length) return []
  const last = points.value[points.value.length - 1]
  const ls = SERIES.map((sr) => ({ key: sr.key, name: sr.name, y: y(last[sr.key]) })).sort((a, b) => a.y - b.y)
  for (let i = 1; i < ls.length; i++) if (ls[i].y - ls[i - 1].y < 13) ls[i].y = ls[i - 1].y + 13 // no overlap
  return ls
})

const MONTHS = ['янв', 'фев', 'мар', 'апр', 'мая', 'июн', 'июл', 'авг', 'сен', 'окт', 'ноя', 'дек']
const xTicks = computed(() => {
  const n = points.value.length
  if (!n) return []
  const every = Math.max(1, Math.ceil(n / Math.max(1, Math.floor((width.value - ML - MR) / 70))))
  return Array.from({ length: n }, (_, i) => i).filter((i) => i % every === 0)
})
function tickLabel(i) {
  const d = new Date(points.value[i].t * 1000)
  return period.value === '24h' ? `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
    : `${d.getDate()} ${MONTHS[d.getMonth()]}`
}
function fullLabel(t) {
  const d = new Date(t * 1000)
  return `${d.getDate()} ${MONTHS[d.getMonth()]}, ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}
function move(ev) {
  if (!points.value.length || !box.value) return
  const r = box.value.getBoundingClientRect()
  const px = ev.clientX - r.left
  let best = 0
  points.value.forEach((_, i) => { if (Math.abs(x(i) - px) < Math.abs(x(best) - px)) best = i })
  hover.value = best
  tipX.value = px > r.width - 220 ? px - 214 : px + 14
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
.card { --s1: #257de0; --s2: #f47230; --s3: #00b894; }
@media (prefers-color-scheme: dark) { .card { --s1: #338ced; --s2: #e76624; --s3: #00a888; } }
.seg { display: inline-flex; }
.seg button { border-radius: 0; margin-left: -1px; }
.seg button:first-child { border-radius: 6px 0 0 6px; margin-left: 0; }
.seg button:last-child { border-radius: 0 6px 6px 0; }
.seg button.on { background: var(--accent-soft); color: var(--accent); border-color: var(--accent); position: relative; z-index: 1; }
.meters { margin-bottom: 16px; }
.meter .stat { margin: 2px 0 6px; }
.bar { height: 6px; background: var(--bg); border-radius: 3px; overflow: hidden; margin-bottom: 6px; }
.bar div { height: 100%; background: var(--accent); border-radius: 3px; }
.bar div.high { background: var(--warn); }
.bar div.crit { background: var(--err); }
.hint { display: inline-block; width: 14px; height: 14px; line-height: 14px; text-align: center; border-radius: 50%;
  border: 1px solid var(--line); font-size: 10px; cursor: help; }
.legend { display: flex; flex-wrap: wrap; gap: 4px 16px; margin-bottom: 6px; font-size: 12px; align-items: center; }
.legend .item { display: inline-flex; align-items: center; gap: 6px; }
.legend i, .tip-r i { display: inline-block; width: 10px; height: 3px; border-radius: 2px; }
.chart { position: relative; min-height: 60px; }
.chart svg { display: block; }
.grid-lines line { stroke: var(--line); }
.grid-lines text, .xl, .end { fill: var(--muted); font-size: 11px; }
.end { fill: var(--text); }
.ln { fill: none; stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
.cross { stroke: var(--muted); stroke-width: 1; opacity: 0.5; }
.dot { stroke: var(--panel); stroke-width: 2; }
.empty { padding: 16px 0; }
.tip { position: absolute; pointer-events: none; background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
  padding: 8px 10px; font-size: 12px; min-width: 190px; box-shadow: 0 4px 16px rgba(0, 0, 0, .12); z-index: 2; }
.tip-h { font-weight: 600; margin-bottom: 4px; }
.tip-r { display: flex; align-items: center; gap: 6px; padding: 1px 0; }
.tip-r span { flex: 1; }
.tip-r b { font-variant-numeric: tabular-nums; }
</style>
