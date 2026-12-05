<template>
  <h1>Журнал</h1>
  <div class="card">
    <table>
      <tr><th>Время</th><th>Тип</th><th>Событие</th></tr>
      <tr v-for="(e, i) in events" :key="i">
        <td class="muted small" style="white-space: nowrap">{{ fmtDate(e.at) }}</td>
        <td class="small">{{ e.kind }}</td>
        <td>{{ e.text }}</td>
      </tr>
    </table>
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { api, fmtDate } from '../api'

const events = ref([])
onMounted(async () => (events.value = await api('events?limit=500')))
</script>
