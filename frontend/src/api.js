import { reactive } from 'vue'

// relative URLs: the panel may live under a secret prefix
export const toast = reactive({ text: '', kind: 'ok', t: 0 })

export function notify(text, kind = 'ok') {
  toast.text = text
  toast.kind = kind
  clearTimeout(toast.t)
  toast.t = setTimeout(() => (toast.text = ''), kind === 'err' ? 8000 : 3500)
}

export async function api(path, { method = 'GET', body, raw = false } = {}) {
  const r = await fetch('api/' + path.replace(/^\//, ''), {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
    credentials: 'same-origin',
  })
  if (r.status === 401 && !path.startsWith('login')) {
    location.hash = '#/login'
    throw new Error('Требуется вход')
  }
  if (!r.ok) {
    let msg = r.statusText
    try {
      const j = await r.json()
      msg = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail)
    } catch {}
    notify(msg, 'err')
    throw new Error(msg)
  }
  if (raw) return r
  const data = await r.json()
  reportApply(data && data.apply)
  return data
}

export function reportApply(a) {
  if (!a) return
  if (!a.ok) notify('Не применено: ' + a.errors.join('; '), 'err')
  else if (a.warnings && a.warnings.length) notify(a.warnings.join('\n'), 'warn')
  else notify(a.changed.length ? 'Применено: ' + a.changed.join(', ') : 'Сохранено')
}

export function fmtDate(v) {
  if (!v) return '—'
  const d = new Date(v.endsWith && !/Z|[+-]\d\d:?\d\d$/.test(v) ? v + 'Z' : v)
  return d.toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' })
}

export function targetLabel(t, exits) {
  if (!t) return '—'
  if (t === 'direct') return 'Напрямую'
  if (t === 'block') return 'Блокировать'
  if (t.startsWith('exit:')) {
    const e = (exits || []).find((x) => 'exit:' + x.id === t)
    return 'Выход: ' + (e ? e.name : '#' + t.slice(5))
  }
  return t
}

const UNITS = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ']
export function fmtBytes(v) {
  if (!v) return '0'
  const k = Math.min(Math.floor(Math.log(v) / Math.log(1024)), UNITS.length - 1)
  const x = v / 1024 ** k
  return `${x.toFixed(x < 10 && k > 0 ? 1 : 0).replace('.', ',')} ${UNITS[k]}`
}
