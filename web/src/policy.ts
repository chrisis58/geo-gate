import Ajv, { type ErrorObject } from 'ajv'
import schema from '../../schemas/policy-v1.schema.json'
import example from '../../examples/policy.json'
import { byProvince } from './areas'

export type Region =
  | { province: string; cities: string[]; all_cities?: never }
  | { province: string; all_cities: true; cities?: never }
export type Protocol = 'tcp' | 'udp'
export type Rule = {
  id: string
  name: string
  enabled: boolean
  protocols: Protocol[]
  ports: string[]
  regions: Region[]
  mode: 'log-only' | 'enforce' | 'whitelist-only'
  allow_ips?: string[]
}
export type Entry = {
  address: string
  comment: string
  enabled: boolean
  scope?: 'all' | 'selected'
  rule_ids?: string[]
}
export interface Policy {
  schema_version: 1
  ip_stack?: 'ipv4' | 'ipv6' | 'dual'
  name: string
  enabled: boolean
  rules: Rule[]
  whitelist: Entry[]
  update: {
    enabled: boolean
    source: 'github' | 'gitee' | 'github-v2'
    frequency: 'daily' | 'weekly'
    time: string
  }
}
export const sample: Policy = {
  ...(example as Policy),
  ip_stack: 'dual',
  whitelist: example.whitelist.map((e) => ({ ...e, scope: 'all' })),
}
export const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x))
export function emptyPolicy(): Policy {
  return {
    schema_version: 1,
    ip_stack: 'dual',
    name: '新建策略',
    enabled: true,
    rules: [],
    whitelist: [],
    update: clone(sample.update),
  }
}
export const regionNames = (r: Rule) => r.regions.flatMap((g) => g.cities ?? [g.province])
export const splitList = (s: string) =>
  s.trim()
    ? s
        .trim()
        .split(/[,，\n]/)
        .map((part) => part.trim())
    : []
export const serialize = (p: Policy) => JSON.stringify(p, null, 2) + '\n'
export const fileLimit = 2 * 1024 * 1024

const shape = new Ajv({ strict: true }).compile<Policy>(schema)
function explain(e: ErrorObject): string {
  const at = e.instancePath || '策略'
  const field = e.params.missingProperty ?? e.params.additionalProperty
  if (e.instancePath.endsWith('/ports') || e.instancePath.includes('/ports/'))
    return at + ' 请输入 1–65535 的端口或范围，使用逗号分隔且不重复'
  if (e.instancePath.endsWith('/rule_ids') || field === 'rule_ids')
    return at + ' 请至少选择一条规则，且仅指定规则时可设置关联'
  if (e.instancePath.endsWith('/regions'))
    return at + (e.keyword === 'maxItems' ? ' 仅白名单模式不允许设置地区' : ' 请至少选择一个允许地区')
  if (e.instancePath.endsWith('/name')) return at + ' 名称不能为空，最长 64 个字符'
  if (e.keyword === 'required') return at + ' 缺少字段 ' + field
  if (e.keyword === 'additionalProperties') return at + ' 存在未知字段 ' + field
  if (e.keyword === 'uniqueItems') return at + ' 存在重复项'
  if (e.keyword === 'maxItems') return at + ' 最多允许 ' + e.params.limit + ' 项'
  if (e.keyword === 'enum') return at + ' 仅支持 ' + e.params.allowedValues.join('、')
  return at + ' 格式不符合策略规范 v1'
}

function ipv4(addr: string) {
  const parts = addr.split('.')
  if (parts.length !== 4 || parts.some((n) => !/^(0|[1-9]\d{0,2})$/.test(n) || +n > 255)) return
  return parts.reduce((a, n) => a * 256n + BigInt(n), 0n)
}

function ipv6(addr: string) {
  if (addr.includes('.')) {
    const pos = addr.lastIndexOf(':') + 1
    const tail = ipv4(addr.slice(pos))
    if (tail === undefined) return
    addr = addr.slice(0, pos) + (tail >> 16n).toString(16) + ':' + (tail & 65535n).toString(16)
  }
  const halves = addr.split('::')
  if (halves.length > 2) return
  const parts = (s: string) => (s ? s.split(':') : [])
  const left = parts(halves[0]),
    right = parts(halves[1])
  const zeros = 8 - left.length - right.length
  if (halves.length === 2 ? zeros < 1 : zeros !== 0) return
  const words = [...left, ...Array<string>(zeros).fill('0'), ...right]
  if (words.some((n) => !/^[a-f0-9]{1,4}$/i.test(n))) return
  const n = words.reduce((a, w) => (a << 16n) + BigInt('0x' + w), 0n)
  if (n >> 32n !== 0xffffn) return n
}

function checkAddresses(items: string[], label: string) {
  const seen = new Set<string>()
  const spans: Record<number, [bigint, bigint][]> = { 32: [], 128: [] }
  for (const ip of items) {
    const [addr, mask, ...extra] = ip.split('/')
    const bits = addr.includes(':') ? 128 : 32
    const start = bits === 128 ? ipv6(addr) : ipv4(addr)
    const prefix = Number(mask ?? bits)
    const invalid = label + '：请填写有效 IPv4、IPv6 地址或对齐的 CIDR，禁止 /0（' + ip + '）'
    if (
      start === undefined ||
      extra.length ||
      ip.trim() !== ip ||
      (mask !== undefined && !/^[1-9]\d{0,2}$/.test(mask)) ||
      prefix > bits
    )
      return invalid
    const size = 1n << BigInt(bits - prefix)
    if (start % size !== 0n) return invalid
    const key = [bits, start, prefix].join('/')
    if (seen.has(key)) return label + '：重复地址 ' + ip
    seen.add(key)
    spans[bits].push([start, start + size])
  }
  for (const bits of [32, 128]) {
    let end = 0n
    for (const [lo, hi] of spans[bits].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      if (lo > end) break
      if (hi > end) end = hi
    }
    if (end === 1n << BigInt(bits))
      return label + '：不能放行整个 ' + (bits === 32 ? 'IPv4' : 'IPv6') + ' 地址空间'
  }
}
type Interval = { lo: number; hi: number; rule: Rule }
function interval(port: string) {
  const [lo, hi = lo] = port.split('-').map(Number)
  return { lo, hi }
}
export const needsDatabase = (p: Policy) =>
  p.enabled && p.rules.some((r) => r.enabled && r.mode !== 'whitelist-only')
export const applicable = (p: Policy, id: string) =>
  p.whitelist.filter((e) => e.enabled && (e.scope !== 'selected' || e.rule_ids?.includes(id)))

export function withoutRule(p: Policy, id: string): Policy {
  const next = clone(p)
  next.rules = next.rules.filter((r) => r.id !== id)
  next.whitelist = next.whitelist.filter((e) => {
    if (e.scope !== 'selected') return true
    e.rule_ids = e.rule_ids!.filter((ruleId) => ruleId !== id)
    return e.rule_ids.length > 0
  })
  return next
}

export function validate(value: unknown): string[] {
  if (!shape(value)) return [explain(shape.errors![0])]
  const errors: string[] = []
  if (
    value.update.source === 'github-v2' &&
    (value.ip_stack ?? 'ipv4') !== 'ipv4' &&
    needsDatabase(value)
  )
    errors.push('固定快照仅支持 IPv4，请选择 GitHub 或 Gitee 最新库')
  const ids = new Set()
  const ranges: Record<Protocol, Interval[]> = { tcp: [], udp: [] }
  const global = value.whitelist.filter((e) => e.scope !== 'selected')
  const error = checkAddresses(
    global.map((e) => e.address),
    '全部规则白名单',
  )
  if (error) errors.push(error)
  const known = new Set(value.rules.map((r) => r.id))
  for (const e of value.whitelist) {
    if (e.scope !== 'selected') continue
    const bad = e.rule_ids!.find((id) => !known.has(id))
    if (bad) return ['白名单引用不存在的规则 ' + bad]
    const invalid = checkAddresses([e.address], '指定规则白名单')
    if (invalid) return [invalid]
  }
  for (const rule of value.rules) {
    if (ids.has(rule.id)) errors.push('规则 ID 重复：' + rule.id)
    ids.add(rule.id)
    const provinces = new Set()
    for (const g of rule.regions ?? []) {
      if (!byProvince.has(g.province) || g.cities?.some((c) => !byProvince.get(g.province)!.includes(c)))
        errors.push(rule.name + ' 的省市不存在或不匹配：' + g.province)
      if (provinces.has(g.province)) errors.push(rule.name + ' 的省份重复：' + g.province)
      provinces.add(g.province)
    }
    const entries = applicable(value, rule.id)
    const authorized = [...entries.map((e) => e.address), ...(rule.allow_ips ?? [])]
    if (rule.mode === 'whitelist-only' && rule.enabled && !authorized.length)
      errors.push('「' + rule.name + '」仅白名单模式至少需要一个已启用的白名单地址')
    if (rule.allow_ips?.length || entries.some((e) => e.scope === 'selected')) {
      const err = checkAddresses(authorized, rule.name + ' 的白名单')
      if (err) errors.push(err)
    }
    for (const port of rule.ports) {
      const { lo, hi } = interval(port)
      if (lo > hi || hi > 65535) errors.push(rule.name + ' 的端口超出范围或起止颠倒：' + port)
      for (const proto of rule.protocols) {
        const hit = ranges[proto].find(
          (r) => (r.rule === rule || (rule.enabled && r.rule.enabled)) && lo <= r.hi && hi >= r.lo,
        )
        if (hit)
          errors.push(
            rule.name +
              ' 的 ' +
              proto.toUpperCase() +
              ' 端口 ' +
              port +
              ' 与「' +
              hit.rule.name +
              '」重叠',
          )
        ranges[proto].push({ lo, hi, rule })
      }
    }
    if (errors.length > 10) break
  }
  if (new Blob([serialize(value)]).size > fileLimit) errors.push('策略文件不能超过 2 MB')
  return [...new Set(errors)]
}
export function warnings(p: Policy) {
  const notes: string[] = []
  const active = p.rules.filter((r) => r.enabled)
  if (!p.enabled) notes.push('整份策略已停用。')
  if (!active.length) notes.push('没有启用的访问规则。')
  if (!p.whitelist.some((e) => e.enabled && e.scope !== 'selected'))
    notes.push('没有适用于全部规则的白名单，请核对管理端口的授权。')
  if (
    p.whitelist.some(
      (e) => e.enabled && /^(?:(192\.0\.2|198\.51\.100|203\.0\.113)\.|2001:0?db8:)/i.test(e.address),
    )
  )
    notes.push('白名单含文档示例地址，部署前请替换为实际公网出口。')
  if (
    active.some(
      (r) =>
        r.protocols.includes('tcp') &&
        r.ports.some((port) => {
          const { lo, hi } = interval(port)
          return lo <= 22 && hi >= 22
        }),
    )
  )
    notes.push('涉及 TCP 22 端口，请确认 SSH 管理通道可用。')
  return notes
}
export function parsePolicy(text: string): Policy {
  let data: unknown
  try {
    data = JSON.parse(text.replace(/^\uFEFF/, ''))
  } catch {
    throw Error('JSON 解析失败，请检查文件语法')
  }
  if ((data as Policy | null)?.schema_version !== 1)
    throw Error('仅支持 schema_version 为 1 的 GeoGate 策略文件')
  const errors = validate(data)
  if (errors.length) throw Error(errors[0])
  return unifyWhitelist(data as Policy)
}

// Run after validation, so an unknown scope or an invalid binding can never become global.
export function unifyWhitelist(p: Policy): Policy {
  const next = clone(p)
  for (const entry of next.whitelist) entry.scope ??= 'all'
  const legacy = new Map<string, Entry>()
  for (const rule of next.rules) {
    rule.regions ??= []
    for (const address of rule.allow_ips ?? []) {
      const [a, mask] = address.split('/')
      const key = a.includes(':')
        ? ['6', ipv6(a), mask ?? '128'].join('/')
        : ['4', ipv4(a), mask ?? '32'].join('/')
      let e = legacy.get(key)
      if (!e) {
        e = { address, comment: '', enabled: true, scope: 'selected', rule_ids: [] }
        legacy.set(key, e)
        next.whitelist.push(e)
      }
      e.rule_ids!.push(rule.id)
    }
    delete rule.allow_ips
  }
  const issue = validate(next)[0]
  if (issue) throw Error('合并旧版白名单失败，' + issue)
  return next
}
