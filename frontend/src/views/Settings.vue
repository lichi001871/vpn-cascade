<template>
  <h1>Настройки</h1>

  <div v-if="node" class="card">
    <h2>Входной узел</h2>
    <div class="grid">
      <label class="f"><span>Публичный адрес (IP или домен для клиентов)</span><input v-model="node.public_host" /></label>
      <label class="f"><span>Внешний интерфейс</span><input v-model="node.wan_iface" /></label>
      <label class="f"><span>Порт AmneziaWG (UDP)</span><input v-model.number="node.awg_port" type="number" /></label>
      <label class="f"><span>Подсеть клиентов</span><input v-model="node.awg_subnet" /></label>
      <label class="f"><span>MTU клиентов (для 3.1 рекомендуют 1280)</span><input v-model="node.mtu" /></label>
      <label class="f"><span>DNS-серверы для узла (через запятую)</span><input v-model="dnsText" /></label>
    </div>
    <label class="f"><span>Адрес install.sh (для команды установки выходов)</span><input v-model="node.install_url" placeholder="https://…/install.sh" /></label>
    <label class="row" style="margin-bottom: 12px"><input v-model="node.block_quic_via_exits" type="checkbox" />
      Блокировать QUIC (UDP 443) для трафика через выходы — браузер перейдёт на TCP</label>
    <label class="row" style="margin-bottom: 4px"><input v-model="node.ru_direct" type="checkbox" />
      Российские сайты всегда напрямую</label>
    <p class="muted small" style="margin: 0 0 12px 24px">Домены .ru, .рф, .su и российские IP-адреса идут с входного узла, даже если попали в широкий список подсетей
      или включён «Весь трафик через этот выход». Домены, явно указанные в правилах, и подсети «всегда через выход» по-прежнему уходят в свой выход.</p>
    <label class="row" style="margin-bottom: 4px"><input v-model="node.exit_tcp_proxy" type="checkbox" />
      Скрывать TCP-отпечаток устройства на выходах AmneziaWG и роутерах</label>
    <p class="muted small" style="margin: 0 0 12px 24px">TCP-соединения клиента заканчиваются на входном узле, и он открывает их заново через выход.
      Сайт видит TCP как у сервера (метки времени, параметры, TTL), а не как у телефона или компьютера. На выходах VLESS, Hysteria2 и Xray так всегда.
      Скорость через выход может стать немного ниже: TCP проходит через sing-box, а не только через ядро.</p>
    <button class="primary" @click="saveNode">Сохранить</button>
  </div>

  <div v-if="awg" class="card">
    <div class="row"><h2>Параметры AmneziaWG {{ awg.protocol_version }}</h2><span class="spacer" />
      <button @click="showAwg = !showAwg">{{ showAwg ? 'Скрыть' : 'Показать' }}</button></div>
    <p class="muted small">После изменения общих параметров (S1–S4, H1–H4, HeaderProtectionKey, RandomTrailers) всем клиентам нужно выдать конфиги заново.</p>
    <template v-if="showAwg">
      <div class="grid">
        <label v-for="k in keys" :key="k" class="f"><span>{{ k }}<span v-if="awg.shared_keys.includes(k)" class="muted"> · общий</span></span>
          <input v-model="awg.params[k]" /></label>
      </div>
      <div class="row">
        <button class="primary" @click="saveAwg">Сохранить параметры</button>
        <button class="danger" @click="regen">Сгенерировать заново</button>
      </div>
    </template>
  </div>

  <div class="card">
    <h2>Применение конфигурации</h2>
    <p class="muted small">Изменения применяются автоматически. Здесь можно посмотреть итоговые файлы или применить их повторно.</p>
    <div class="row">
      <button @click="applyNow">Применить сейчас</button>
      <button v-for="k in ['awg', 'nft', 'dnsmasq', 'singbox']" :key="k" @click="showPreview(k)">{{ k }}</button>
    </div>
    <pre v-if="previewText" style="margin-top: 12px">{{ previewText }}</pre>
  </div>

  <div class="card">
    <h2>Доступ</h2>
    <div class="row">
      <input v-model="adm.login" placeholder="логин" />
      <input v-model="adm.password" type="password" placeholder="новый пароль (от 10 символов)" />
      <button @click="saveAdmin">Сменить</button>
    </div>
    <p class="muted small" style="margin-top: 12px">API-токен для автоматизации (заголовок Authorization: Bearer …):</p>
    <div class="row"><button @click="loadToken">Показать токен</button><code v-if="token">{{ token }}</code></div>
  </div>

  <div class="card">
    <h2>Резервная копия</h2>
    <p class="muted small">Файл содержит закрытые ключи. С ним узел переносится на другой VPS: установить install.sh entry и восстановить копию.</p>
    <div class="row">
      <a class="btn" href="api/backup">Скачать копию</a>
      <label class="btn">Восстановить из файла<input type="file" accept=".json" style="display: none" @change="restore" /></label>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { api, notify, reportApply } from '../api'

const node = ref(null)
const dnsText = ref('')
const awg = ref(null)
const showAwg = ref(false)
const previewText = ref('')
const adm = ref({ login: 'admin', password: '' })
const token = ref('')
const keys = computed(() => Object.keys(awg.value?.params || {}))

async function load() {
  node.value = await api('node')
  dnsText.value = node.value.upstream_dns.join(', ')
  awg.value = await api('awg')
}
async function saveNode() {
  node.value.upstream_dns = dnsText.value.split(/[,\s]+/).filter(Boolean)
  await api('node', { method: 'PUT', body: node.value })
}
async function saveAwg() {
  await api('awg', { method: 'PUT', body: awg.value.params })
}
async function regen() {
  if (!confirm('Сгенерировать новые параметры? Все выданные клиентам конфиги перестанут работать.')) return
  await api('awg/regenerate', { method: 'POST' })
  awg.value = await api('awg')
}
async function applyNow() {
  reportApply(await api('apply', { method: 'POST' }))
}
async function showPreview(k) {
  const p = await api('preview')
  previewText.value = p[k]
}
async function saveAdmin() {
  await api('admin', { method: 'PUT', body: adm.value })
  notify('Пароль изменён, войдите заново')
  location.hash = '#/login'
}
async function loadToken() {
  token.value = (await api('api-token')).token
}
async function restore(ev) {
  const f = ev.target.files[0]
  if (!f || !confirm('Заменить всё текущее состояние узла содержимым копии?')) return
  await api('restore', { method: 'POST', body: JSON.parse(await f.text()) })
  await load()
}
onMounted(load)
</script>
