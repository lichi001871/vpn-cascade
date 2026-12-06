<template>
  <h1>Обзор</h1>
  <template v-if="d">
    <div v-if="!d.node.public_host" class="warnbox">
      Не задан публичный адрес входного узла — <router-link to="/settings">укажите его в настройках</router-link>, без него не выдать конфиги клиентам.
    </div>
    <div v-if="d.dry_run" class="warnbox">Пробный режим (CASCADE_DRY_RUN=1): конфиги только пишутся в каталог данных, система не меняется.</div>
    <div v-for="w in d.warnings" :key="w" class="warnbox">{{ w }}</div>

    <div class="grid" style="margin-bottom: 16px">
      <div class="card"><div class="muted small">Клиенты</div><div class="stat">{{ d.counts.clients }}</div></div>
      <div class="card"><div class="muted small">Выходные узлы</div><div class="stat">{{ d.counts.exits }}</div></div>
      <div class="card"><div class="muted small">Правила</div><div class="stat">{{ d.counts.rules }}</div></div>
      <div class="card"><div class="muted small">Мониторы</div><div class="stat">{{ d.counts.monitors }}</div></div>
    </div>

    <ServerCard />

    <div class="card">
      <h2>Куда идёт трафик</h2>
      <table>
        <tr><th>Направление</th><th>Доменов</th><th>Подсетей</th></tr>
        <tr v-for="t in d.targets" :key="t.name">
          <td>{{ targetName(t.name) }}</td><td>{{ t.domains }}</td><td>{{ t.nets }}</td>
        </tr>
        <tr><td>Всё остальное</td><td colspan="2" class="muted">напрямую с входного узла</td></tr>
      </table>
    </div>

    <div class="card">
      <div class="row"><h2>Последние события</h2><span class="spacer" /><router-link to="/events">весь журнал</router-link></div>
      <table>
        <tr v-for="(e, i) in d.events" :key="i"><td class="muted small" style="white-space: nowrap">{{ fmtDate(e.at) }}</td><td>{{ e.text }}</td></tr>
      </table>
    </div>
  </template>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { api, fmtDate } from '../api'
import ServerCard from '../components/ServerCard.vue'

const d = ref(null)
const exits = ref([])
function targetName(n) {
  if (n === 'dir') return 'Напрямую (явно)'
  if (n === 'blk') return 'Блокировка'
  const e = exits.value.find((x) => 'ex' + x.id === n)
  return 'Выход: ' + (e ? e.name : n)
}
onMounted(async () => {
  ;[d.value, exits.value] = await Promise.all([api('overview'), api('exits')])
})
</script>
