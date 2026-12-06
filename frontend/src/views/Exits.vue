<template>
  <div class="row"><h1>Выходные узлы</h1><span class="spacer" /><button class="primary" @click="openNew">Добавить выход</button></div>
  <p class="muted">Выход — отдельный VPS (обычно за рубежом). Трафик по маршрутам с этим выходом шифруется и уходит через него.</p>

  <div class="card">
    <table>
      <tr><th>Имя</th><th>Адрес</th><th>Транспорт</th><th>Состояние</th><th>Последний сигнал</th><th></th></tr>
      <tr v-for="e in exits" :key="e.id">
        <td>{{ e.name }}
          <div v-if="e.default_route" class="small"><span class="badge ok">весь трафик</span></div>
          <div v-if="e.router_loop" class="small"><span class="badge err">роутер подключён через VPN</span></div>
          <div v-if="e.ru_fallback" class="small"><span class="badge ok">для российских сайтов</span></div>
          <div v-if="e.always_nets" class="muted small" :title="e.always_nets">всегда через него: {{ e.always_nets.trim().split(/\s+/).length }} подсет.</div>
        </td>
        <td><span v-if="e.router" class="small">роутер подключается<br />к входу, UDP {{ e.port }}</span>
          <code v-else-if="e.host">{{ e.host }}:{{ e.port }}</code><span v-else class="muted">не подключён</span></td>
        <td>{{ NAMES[e.transport] || e.transport }}<div class="muted small">{{ e.summary || e.sni }}</div></td>
        <td>
          <span v-if="e.installing" class="badge warn">устанавливается</span>
          <span v-else-if="!e.enabled" class="badge">выключен</span>
          <span v-else class="badge" :class="{ ok: e.status === 'ok', err: e.status === 'down' }">
            {{ { ok: 'работает', down: 'недоступен', pending: 'ожидает' }[e.status] || e.status }}
          </span>
          <span v-if="e.latency_ms" class="muted small"> {{ e.latency_ms }} мс</span>
        </td>
        <td class="muted small">{{ fmtDate(e.last_seen) }}</td>
        <td class="row" style="justify-content: flex-end">
          <button v-if="e.installing" @click="showJob(e)">Ход установки</button>
          <button v-else-if="e.router" @click="routerFor = e">Настройка роутера</button>
          <button v-else-if="!e.external" @click="openSsh(e)" :title="e.host ? 'Переустановить на этом или другом сервере' : 'Подключиться к серверу по SSH и установить'">
            {{ e.host ? 'Переустановить' : 'Установить по SSH' }}
          </button>
          <button v-if="e.join_command" @click="joinFor = e">Команда вручную</button>
          <button @click="openSettings(e)">Настройки</button>
          <button v-if="e.host" @click="check(e)">Проверить</button>
          <button @click="toggle(e)">{{ e.enabled ? 'Выключить' : 'Включить' }}</button>
          <button class="danger" @click="del(e)">Удалить</button>
        </td>
      </tr>
      <tr v-if="!exits.length"><td colspan="6" class="muted">Выходов пока нет</td></tr>
    </table>
  </div>

  <div v-if="exits.some((e) => e.ru_fallback)" class="card">
    <div class="row"><h2>Российские сайты через выход</h2><span class="spacer" />
      <button v-if="ruVia.length" @click="clearRuVia()">Сбросить все</button></div>
    <p class="muted small">Адреса, которые не открылись с входного узла, но открылись через выход «Для российских сайтов».</p>
    <label class="check"><input type="checkbox" :checked="ruForever" @change="setRuForever($event.target.checked)" />
      Всегда открывать их через выход</label>
    <p class="muted small" style="margin: 2px 0 8px 24px">{{ ruForever
      ? 'Найденный адрес остаётся за выходом навсегда, пока вы его не сбросите.'
      : 'Выключено: адрес идёт через выход 24 часа, потом снова напрямую и при неудаче проверяется заново.' }}</p>
    <table v-if="ruVia.length">
      <tr><th>Адрес</th><th>Выход</th><th>С</th><th>До</th><th></th></tr>
      <tr v-for="v in ruVia" :key="v.ip">
        <td><code>{{ v.ip }}:{{ v.port }}</code></td><td>{{ v.exit_name }}</td>
        <td class="muted small">{{ fmtDate(v.since * 1000) }}</td><td class="muted small">{{ v.forever ? 'навсегда' : fmtDate(v.until * 1000) }}</td>
        <td style="text-align: right"><button @click="clearRuVia(v.ip)">Сбросить</button></td>
      </tr>
    </table>
    <p v-else class="muted small">Пока таких адресов нет.</p>
  </div>

  <!-- new exit -->
  <div v-if="form" class="modal-bg" @click.self="form = null">
    <div class="modal">
      <h2>Новый выходной узел</h2>
      <label class="f"><span>Имя</span><input v-model="form.name" placeholder="Нидерланды-1" /></label>
      <label class="f"><span>Транспорт между входом и выходом</span>
        <select v-model="form.transport">
          <option v-for="(v, k) in transports" :key="k" :value="k">{{ v }}</option>
        </select>
      </label>
      <template v-if="form.transport === 'router'">
        <p class="muted small">Роутер с WireGuard (Keenetic, Netcraze и другие) становится выходом: он сам подключается к входному узлу,
          поэтому белый адрес, проброс портов и KeenDNS не нужны. Трафик выходит в интернет с адреса роутера — домашнего или офисного провайдера,
          это подходит для российских сайтов, которые не пускают адреса дата-центров. После создания панель выдаст файл для загрузки в роутер и инструкцию.</p>
        <label class="check"><input type="checkbox" v-model="form.obfuscation" /> Маскировка AmneziaWG (KeeneticOS / NetcrazeOS 4.2 и новее)</label>
        <p class="muted small">Если прошивка старая или роутер не поддерживает AmneziaWG, снимите галочку: будет обычный WireGuard.</p>
        <div class="row">
          <button class="primary" :disabled="busy" @click="create">Создать</button>
          <button @click="form = null">Отмена</button>
        </div>
      </template>
      <template v-else-if="form.transport === 'amneziawg_import'">
        <p class="muted small">Сервер, на котором уже работает AmneziaWG или WireGuard (поставленный приложением AmneziaVPN, wg-easy, вручную…), подключается как выход: входной узел становится его клиентом. На сервер ничего не устанавливается.
          Выдайте на сервере отдельный ключ для входного узла (в AmneziaVPN: «Поделиться» → ключ vpn:// или файл конфигурации) и не используйте его на других устройствах.
          Если в ключе vpn:// окажется Xray, панель сама подключит его как сервер Xray.</p>
        <label class="f"><span>Ключ vpn:// или содержимое файла .conf</span>
          <textarea v-model="form.link" rows="8" style="width: 100%; font-family: monospace; font-size: 12px" placeholder="vpn://…&#10;или&#10;[Interface]&#10;PrivateKey = …&#10;Address = 10.8.1.5/32&#10;…&#10;[Peer]&#10;PublicKey = …&#10;Endpoint = сервер:порт"></textarea></label>
        <div class="row">
          <button class="primary" :disabled="busy" @click="create">Подключить</button>
          <button @click="form = null">Отмена</button>
        </div>
      </template>
      <template v-else-if="form.transport === 'xray'">
        <p class="muted small">Сервер с уже установленным Xray (AmneziaVPN, 3x-ui, Marzban, свой конфиг) подключается по клиентскому ключу или ссылке, на него ничего не устанавливается.
          Подходят ключ vpn:// из AmneziaVPN («Поделиться» → XRay), ссылки vless://, vmess://, trojan://, ss://, hysteria2:// и JSON-конфигурация клиента Xray.
          Протоколы: VLESS (TCP, WebSocket, gRPC, HTTPUpgrade; TLS или Reality), VMess, Trojan, Shadowsocks, Hysteria2. XHTTP не поддерживается: на входном узле работает sing-box.</p>
        <label class="f"><span>Ключ vpn://, ссылка или JSON-конфигурация</span>
          <textarea v-model="form.link" rows="5" style="width: 100%; font-family: monospace; font-size: 12px" placeholder="vpn://…&#10;или&#10;vless://…@сервер:443?type=tcp&security=reality&pbk=…"></textarea></label>
        <div class="row">
          <button class="primary" :disabled="busy" @click="create">Подключить</button>
          <button @click="form = null">Отмена</button>
        </div>
      </template>
      <template v-else>
      <p v-if="form.transport === 'amneziawg'" class="muted small">Тот же протокол, что у клиентов: свои ключи и параметры маскировки для каждого выхода. Трафик идёт через ядро, без sing-box, поэтому это самый быстрый вариант. На выходе нужен KVM, на OpenVZ/LXC модуль ядра не загрузится.</p>
      <label class="f"><span>Порт на выходе (пусто — по умолчанию: 443 для VLESS, 8443 для Hysteria2, случайный для AmneziaWG)</span><input v-model.number="form.port" type="number" /></label>
      <label v-if="form.transport !== 'amneziawg'" class="f"><span>SNI (сайт для маскировки; пусто — по умолчанию)</span><input v-model="form.sni" placeholder="www.microsoft.com" /></label>

      <h3>Сервер выхода</h3>
      <div class="row" style="margin-bottom: 10px">
        <button :class="{ primary: form.mode === 'ssh' }" @click="form.mode = 'ssh'">Установить автоматически</button>
        <button :class="{ primary: form.mode === 'manual' }" @click="form.mode = 'manual'">Выполню команду сам</button>
      </div>
      <SshFields v-if="form.mode === 'ssh'" :ssh="ssh" />
      <p v-else class="muted small">Панель покажет одноразовую команду, её нужно выполнить на сервере под root.</p>

      <div class="row">
        <button class="primary" :disabled="busy" @click="create">{{ form.mode === 'ssh' ? 'Создать и установить' : 'Создать' }}</button>
        <button @click="form = null">Отмена</button>
      </div>
      </template>
    </div>
  </div>

  <!-- install an existing exit over SSH -->
  <div v-if="sshFor" class="modal-bg" @click.self="sshFor = null">
    <div class="modal">
      <h2>Установка выхода «{{ sshFor.name }}» по SSH</h2>
      <p v-if="sshFor.host" class="muted small">Выход сейчас подключён с адреса {{ sshFor.host }}. После установки на сервер, указанный ниже, он заменит прежний.</p>
      <SshFields :ssh="ssh" />
      <div class="row">
        <button class="primary" :disabled="busy" @click="install(sshFor)">Установить</button>
        <button @click="sshFor = null">Отмена</button>
      </div>
    </div>
  </div>

  <!-- router setup -->
  <div v-if="routerFor" class="modal-bg" @click.self="routerFor = null">
    <div class="modal">
      <h2>Настройка роутера для выхода «{{ routerFor.name }}»</h2>
      <ol class="small" style="padding-left: 18px; line-height: 1.6">
        <li><a class="primary" :href="`api/exits/${routerFor.id}/router.conf`" download><b>Скачайте файл настройки</b></a>.
          В нём ключи этого выхода: не передавайте его посторонним.</li>
        <li>В веб-интерфейсе роутера: <b>Интернет → Другие подключения → WireGuard → Загрузить из файла</b> и выберите скачанный файл.</li>
        <li>У нового подключения <b>не включайте</b> «Использовать для выхода в интернет»: через него ходит только трафик входного узла, а не сам роутер.</li>
        <li>Откройте командную строку роутера (<code>http://адрес-роутера/a</code> или по SSH/Telnet) и выполните по очереди, подставив имя интерфейса
          (его видно командой <code>show interface</code>, обычно <code>Wireguard0</code>, <code>Wireguard1</code>…):
          <pre style="margin: 6px 0; padding: 8px; background: var(--bg2, #f4f4f4); overflow: auto">interface Wireguard0 security-level protected
ip nat Wireguard0
system configuration save</pre>
          Первая строка пускает входной узел только в интернет, без доступа к домашней сети; вторая — выпускает его трафик с адреса роутера.</li>
        <li>Включите подключение. Через минуту выход здесь станет «работает» (или нажмите «Проверить»).</li>
      </ol>
      <p v-if="routerFor.router_loop" class="err">Трафик выхода уходит обратно сюда, а не к провайдеру: роутер сам ходит в интернет через
        VPN-подключение {{ routerFor.router_loop === 'VPN' ? 'к этому входному узлу' : 'клиента «' + routerFor.router_loop + '»' }}. Подробности — кнопка «Проверить».</p>
      <p class="small"><b>Если роутер уже подключён к этому входному узлу как клиент</b> (весь дом через VPN): в «Приоритетах подключений» оставьте
        для политики по умолчанию сначала провайдера, а домашние устройства переведите в отдельную политику, где первым стоит VPN-подключение.
        Сам роутер и выход тогда ходят через провайдера, а устройства дома — через VPN. Одного статического маршрута до входного узла
        недостаточно: так через провайдера пойдёт только само подключение, а трафик выхода всё равно уйдёт в VPN.</p>
      <p class="muted small">Роутер подключается к {{ routerHost }} на UDP-порт {{ routerFor.port }}. Если выход не становится «работает»:
        проверьте, что подключение на роутере включено и есть рукопожатие; при старой прошивке снимите в настройках выхода маскировку AmneziaWG и загрузите файл заново.</p>
      <div class="row"><button @click="routerFor = null">Закрыть</button></div>
    </div>
  </div>

  <!-- exit settings -->
  <div v-if="settingsFor" class="modal-bg" @click.self="settingsFor = null">
    <div class="modal">
      <h2>Выход «{{ settingsFor.name }}»</h2>
      <label class="f"><span>Имя</span><input v-model="settingsForm.name" /></label>
      <template v-if="settingsFor.router">
        <label class="check"><input type="checkbox" v-model="settingsForm.obfuscation" /> Маскировка AmneziaWG (KeeneticOS / NetcrazeOS 4.2 и новее)</label>
        <p class="muted small">После изменения скачайте файл настройки заново и загрузите в роутер вместо старого.</p>
      </template>
      <label v-if="settingsFor.external" class="f"><span>{{ settingsFor.transport === 'xray' ? 'Ключ vpn://, ссылка или JSON-конфигурация сервера Xray' : 'Ключ vpn:// или конфигурация клиента' }}</span>
        <textarea v-model="settingsForm.link" :rows="settingsFor.transport === 'xray' ? 3 : 8" style="width: 100%; font-family: monospace; font-size: 12px"></textarea></label>

      <label class="check"><input type="checkbox" v-model="settingsForm.default_route" /> <b>Весь трафик через этот выход</b></label>
      <p class="muted small">Всё, что не попало в правила, пойдёт через этот выход, а не напрямую с входного узла. Правила «напрямую» и «блокировать» продолжают работать. Такая опция может стоять только у одного выхода: у остальных она снимется.</p>
      <label v-if="settingsForm.default_route" class="check" style="margin-left: 22px">
        <input type="checkbox" v-model="settingsForm.default_fallback" /> Если выход недоступен — временно пускать напрямую
      </label>
      <p v-if="settingsForm.default_route && !settingsForm.default_fallback" class="muted small" style="margin-left: 22px">Пока выход недоступен, трафик не по правилам не пойдёт никуда: адрес входного узла не светится.</p>

      <label class="check" style="margin-top: 12px"><input type="checkbox" v-model="settingsForm.ru_fallback" /> <b>Для российских сайтов</b></label>
      <p class="muted small">Если российский сайт не открывается с входного узла (некоторые сайты не пускают адреса дата-центров), он автоматически пойдёт через этот выход.
        Нужен выход с адресом, который такие сайты пускают, например у обычного российского провайдера. Работает при включённой настройке «Российские сайты всегда напрямую».</p>

      <label class="f" style="margin-top: 12px"><span>Подсети, которые всегда идут через этот выход (по одной в строке; проверяются раньше всех правил)</span>
        <textarea v-model="settingsForm.always_nets" rows="6" style="width: 100%; font-family: monospace" placeholder="91.108.4.0/22&#10;149.154.160.0/20&#10;8.8.8.8"></textarea>
      </label>

      <div class="row">
        <button class="primary" :disabled="busy" @click="saveSettings">Сохранить</button>
        <button @click="settingsFor = null">Отмена</button>
      </div>
    </div>
  </div>

  <!-- progress -->
  <div v-if="job" class="modal-bg" @click.self="closeJob">
    <div class="modal">
      <h2>Установка выхода «{{ job.name }}»</h2>
      <p>
        <span class="badge" :class="{ ok: job.state === 'ok', err: job.state === 'error', warn: job.state === 'running' }">
          {{ { running: 'идёт установка', ok: 'готово', error: 'ошибка' }[job.state] }}
        </span>
        <span class="muted small"> {{ job.target }}</span>
      </p>
      <p v-if="job.state === 'running'" class="muted small">Обычно занимает 2–5 минут: на сервер ставятся пакеты, а для AmneziaWG ещё собирается модуль ядра. Окно можно закрыть, установка продолжится.</p>
      <p v-if="job.error" class="err">{{ job.error }}</p>
      <pre ref="logEl">{{ (job.log || []).join('\n') }}</pre>
      <p v-if="job.host_key" class="muted small">Ключ сервера: <code>{{ job.host_key }}</code></p>
      <div class="row">
        <button v-if="job.state === 'error'" @click="retry">Повторить</button>
        <button class="primary" @click="closeJob">{{ job.state === 'running' ? 'Свернуть' : 'Закрыть' }}</button>
      </div>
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
import { defineComponent, h, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { api, fmtDate, notify } from '../api'

const NAMES = { vless_reality: 'VLESS + Reality', hysteria2: 'Hysteria2', amneziawg: 'AmneziaWG 3.1', xray: 'Готовый Xray', amneziawg_import: 'Готовый AmneziaWG', router: 'Роутер' }

// SSH connection fields, shared by "new exit" and "install existing"
const SshFields = defineComponent({
  props: { ssh: Object },
  setup(props) {
    const field = (label, key, attrs = {}) =>
      h('label', { class: 'f' }, [h('span', label), h('input', {
        value: props.ssh[key], onInput: (ev) => (props.ssh[key] = attrs.type === 'number' ? Number(ev.target.value) : ev.target.value), ...attrs,
      })])
    return () => h('div', [
      h('div', { class: 'row', style: 'align-items: flex-end' }, [
        h('div', { style: 'flex: 3' }, [field('Адрес сервера (IP или имя)', 'host', { placeholder: '203.0.113.20', autocomplete: 'off' })]),
        h('div', { style: 'flex: 1' }, [field('Порт SSH', 'port', { type: 'number' })]),
      ]),
      field('Логин', 'user', { autocomplete: 'off' }),
      h('div', { class: 'row', style: 'margin-bottom: 10px' }, [
        h('button', { class: { primary: !props.ssh.useKey }, onClick: () => (props.ssh.useKey = false) }, 'Пароль'),
        h('button', { class: { primary: props.ssh.useKey }, onClick: () => (props.ssh.useKey = true) }, 'SSH-ключ'),
      ]),
      props.ssh.useKey
        ? h('label', { class: 'f' }, [h('span', 'Закрытый ключ (OpenSSH или PEM)'), h('textarea', {
          value: props.ssh.private_key, rows: 5, style: 'width: 100%; font-family: monospace; font-size: 12px',
          placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----', onInput: (ev) => (props.ssh.private_key = ev.target.value),
        })])
        : null,
      field(props.ssh.useKey ? 'Пароль ключа (если есть)' : 'Пароль', 'password', { type: 'password', autocomplete: 'new-password' }),
      h('p', { class: 'muted small' },
        'Нужен root или пользователь с sudo. Пароль и ключ не сохраняются: панель держит их в памяти только на время установки. ' +
        'Сервер: Ubuntu 22.04/24.04 или Debian 12, KVM.'),
    ])
  },
})

const exits = ref([])
const transports = ref({})
const form = ref(null)
const sshFor = ref(null)
const joinFor = ref(null)
const routerFor = ref(null)
const routerHost = ref('')
const job = ref(null)
const settingsFor = ref(null)
const settingsForm = ref({})
const ruVia = ref([])
const ruForever = ref(false)
const busy = ref(false)
const logEl = ref(null)
const ssh = ref(blankSsh())
let timer = null

function blankSsh() {
  return { host: '', port: 22, user: 'root', password: '', private_key: '', useKey: false }
}
function sshBody() {
  const s = ssh.value
  return { host: s.host.trim(), port: s.port || 22, user: s.user.trim() || 'root', password: s.password,
    private_key: s.useKey ? s.private_key : '' }
}
function forgetSecrets() {
  ssh.value.password = ''
  ssh.value.private_key = ''
}
function sshValid() {
  const s = ssh.value
  if (!s.host.trim()) { notify('Укажите адрес сервера', 'err'); return false }
  if (!s.password && !(s.useKey && s.private_key.trim())) { notify('Укажите пароль или SSH-ключ', 'err'); return false }
  return true
}

async function load() {
  exits.value = await api('exits')
  const needNode = (!routerHost.value && exits.value.some((e) => e.router)) || exits.value.some((e) => e.ru_fallback)
  const node = needNode ? await api('node') : null
  if (node && !routerHost.value) routerHost.value = node.public_host
  if (node) ruForever.value = !!node.ru_via_forever
  ruVia.value = exits.value.some((e) => e.ru_fallback) ? await api('ru-via') : []
}
function openNew() {
  ssh.value = blankSsh()
  form.value = { name: '', transport: 'amneziawg', port: null, sni: '', mode: 'ssh', link: '', obfuscation: true }
}
function openSsh(e) {
  const keep = ssh.value
  ssh.value = { ...blankSsh(), host: e.host || '', port: keep.port || 22, user: keep.user || 'root' }
  sshFor.value = e
}
async function create() {
  if (!form.value.name.trim()) return notify('Укажите имя', 'err')
  const xray = ['xray', 'amneziawg_import'].includes(form.value.transport)
  if (xray && !form.value.link.trim()) return notify('Вставьте ссылку, ключ или конфигурацию', 'err')
  const installs = !xray && form.value.transport !== 'router'  // only new servers are installed over SSH
  if (installs && form.value.mode === 'ssh' && !sshValid()) return
  busy.value = true
  try {
    const { mode, ...body } = form.value
    if (body.transport === 'router') {
      const e = await api('exits', { method: 'POST', body: { name: body.name, transport: 'router', obfuscation: body.obfuscation } })
      form.value = null
      await load()
      routerFor.value = e
      return
    }
    if (xray) {
      const e = await api('exits', { method: 'POST', body: { name: body.name, transport: body.transport, link: body.link } })
      form.value = null
      notify(`Подключено: ${e.summary}, ${e.host}:${e.port}. Состояние появится после проверки`)
      await load()
      return
    }
    delete body.link
    if (!body.port) delete body.port
    if (body.transport === 'amneziawg') delete body.sni
    const e = await api('exits', { method: 'POST', body })
    form.value = null
    await load()
    if (mode === 'ssh') await startInstall(e)
    else joinFor.value = e
  } finally {
    busy.value = false
  }
}
async function install(e) {
  if (!sshValid()) return
  busy.value = true
  try {
    await startInstall(e)
    sshFor.value = null
  } finally {
    busy.value = false
  }
}
async function startInstall(e) {
  try {
    const j = await api(`exits/${e.id}/install`, { method: 'POST', body: sshBody() })
    job.value = { ...j, name: e.name }
  } finally {
    forgetSecrets()
  }
  await load()
  poll()
}
async function showJob(e) {
  job.value = { ...(await api(`exits/${e.id}/install`)), name: e.name }
  poll()
}
function poll() {
  clearTimeout(timer)
  if (!job.value || job.value.state !== 'running') return
  timer = setTimeout(async () => {
    if (!job.value) return
    try {
      const j = await api(`exits/${job.value.exit_id}/install`)
      const atBottom = !logEl.value || logEl.value.scrollTop + logEl.value.clientHeight >= logEl.value.scrollHeight - 20
      job.value = { ...j, name: job.value.name }
      if (atBottom) nextTick(() => logEl.value && (logEl.value.scrollTop = logEl.value.scrollHeight))
      if (j.state !== 'running') {
        await load()
        notify(j.state === 'ok' ? `Выход «${job.value.name}» установлен` : `Установка не удалась: ${j.error}`, j.state === 'ok' ? 'ok' : 'err')
      }
    } catch {}
    poll()
  }, 2000)
}
function closeJob() {
  clearTimeout(timer)
  job.value = null
  load()
}
function retry() {
  const e = exits.value.find((x) => x.id === job.value.exit_id)
  job.value = null
  if (e) openSsh(e)
}
async function setRuForever(on) {
  await api('ru-via/mode', { method: 'PUT', body: { forever: on } })
  await load()
}
async function clearRuVia(ip) {
  await api('ru-via' + (ip ? '?ip=' + encodeURIComponent(ip) : ''), { method: 'DELETE' })
  await load()
}
function openSettings(e) {
  settingsForm.value = { name: e.name, default_route: e.default_route, default_fallback: e.default_fallback,
    always_nets: e.always_nets, ru_fallback: e.ru_fallback, ...(e.external ? { link: e.link } : {}),
    ...(e.router ? { obfuscation: e.obfuscation } : {}) }
  settingsFor.value = e
}
async function saveSettings() {
  busy.value = true
  try {
    await api(`exits/${settingsFor.value.id}`, { method: 'PATCH', body: settingsForm.value })
    settingsFor.value = null
    notify('Сохранено')
    await load()
  } finally {
    busy.value = false
  }
}
async function check(e) {
  const r = await api(`exits/${e.id}/check`, { method: 'POST' })
  notify(`${e.name}: ${r.status}${r.latency_ms ? ', ' + r.latency_ms + ' мс' : ''} — ${r.detail}`, r.status === 'ok' ? 'ok' : 'warn')
  await load()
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
onUnmounted(() => clearTimeout(timer))
</script>
