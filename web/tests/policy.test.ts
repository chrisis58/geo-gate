import test from 'node:test'
import { nextTick } from 'vue'
import { useProfiles } from '../src/profiles'
import assert from 'node:assert/strict'
import {
  applicable,
  withoutRule,
  clone,
  emptyPolicy,
  parsePolicy,
  serialize,
  validate,
  sample,
  warnings,
} from '../src/policy'
import { provinces, matchesArea } from '../src/areas'
import serverRegions from '../../server/regions.json'

test('服务端地区清单与浏览器选项完全一致', () => {
  assert.deepEqual(serverRegions, Object.fromEntries(provinces.map((p) => [p.name, p.cities])))
})

test('示例可无损导入导出，兼容 UTF-8 BOM', () => {
  assert.deepEqual(parsePolicy('\uFEFF' + serialize(sample)), sample)
  assert.deepEqual(parsePolicy(serialize(emptyPolicy())), emptyPolicy())
})
test('语法、版本、未知字段和类型错误不可导入', () => {
  for (const text of [
    '{',
    'null',
    '[]',
    '{"schema_version":99}',
    JSON.stringify({ ...sample, custom: true }),
    JSON.stringify({ ...sample, enabled: 'true' }),
  ]) {
    assert.throws(() => parsePolicy(text))
  }
})
test('全省、直辖市、拼音搜索和跨省检查', () => {
  assert.equal(provinces.length, 31)
  assert(matchesArea('杭州市', 'hangzhou'))
  assert(matchesArea('杭州市', 'hz'))
  const p = clone(sample)
  p.rules[0].regions = [
    { province: '广东省', all_cities: true },
    { province: '天津市', all_cities: true },
  ]
  assert.deepEqual(validate(p), [])
  p.rules[0].regions = [{ province: '浙江省', cities: ['广州市'] }]
  assert.match(validate(p)[0], /省市/)
  p.rules[0].regions = [{ province: '台湾省', all_cities: true }]
  assert.match(validate(p)[0], /省市/)
})
test('拒绝重复 ID、空地区和重复省份', () => {
  const p = clone(sample)
  p.rules[0].id = p.rules[1].id
  assert.match(validate(p)[0], /ID/)
  p.rules[0].regions = []
  assert.match(validate(p)[0], /地区/)
  p.rules[0].id = 'unique'
  p.rules[0].regions = [
    { province: '浙江省', all_cities: true },
    { province: '浙江省', cities: ['杭州市'] },
  ]
  assert.match(validate(p)[0], /省份重复/)
})
test('同协议检查端口范围交集，停用后不占用端口', () => {
  const p = clone(sample)
  p.rules[0].ports = ['443-445']
  assert.match(validate(p)[0], /重叠/)
  p.rules[0].protocols = ['udp']
  assert.deepEqual(validate(p), [])
  p.rules[0].protocols = ['udp', 'tcp']
  p.rules[0].enabled = false
  assert.deepEqual(validate(p), [])
  p.rules[0].ports = ['443-445', '444']
  assert.match(validate(p)[0], /重叠/)
})
test('拒绝错误端口与越界，允许合法边界值', () => {
  const p = clone(sample)
  for (const port of ['0', '65536', '123-12', 'abc', '1.2', '8080;drop', '65535-65536', '-80']) {
    p.rules[0].ports = [port]
    assert.ok(validate(p).length, port)
  }
  p.rules[0].ports = ['1', '65535']
  assert.deepEqual(validate(p), [])
})
test('验证 IPv4、CIDR 对齐、重复地址和全网放行', () => {
  const p = clone(sample)
  for (const ip of [
    '1.2.3.256',
    '192.0.2.3/24',
    '::1/64',
    '0.0.0.0/0',
    '1.1.1.1/-1',
    '127.00.0.1',
    '1.1.1.1/33',
    '198.51.100.20',
  ]) {
    p.whitelist[0].address = ip
    assert.ok(validate(p).length, ip)
  }
  p.whitelist[0].address = '0.0.0.0/1'
  p.rules[0].allow_ips = ['128.0.0.0/1']
  assert.match(validate(p)[0], /整个 IPv4/)
})
test('SSH 和示例地址给出部署提示', () => {
  const p = clone(sample)
  p.rules[0].ports = ['20-23']
  assert.deepEqual(validate(p), [])
  assert.match(warnings(p).join(''), /SSH/)
  assert.match(warnings(p).join(''), /示例/)
})
test('更新时间格式、协议和执行模式受限', () => {
  const p = clone(sample)
  p.update.time = '25:00'
  assert.ok(validate(p).length)
  for (const patch of [
    { protocols: ['icmp'] },
    { mode: 'accept' },
    { regions: [{ province: '江苏省', all_cities: true, cities: ['苏州市'] }] },
  ]) {
    assert.ok(validate({ ...sample, rules: [{ ...sample.rules[0], ...patch }] }).length)
  }
})

function store(raw: string | null = null) {
  return {
    raw,
    blocked: false,
    getItem() {
      return this.raw
    },
    setItem(_key: string, value: string) {
      if (this.blocked) throw Error('QuotaExceededError')
      this.raw = value
    },
  }
}
test('本地存储被禁用或损坏时保留原存档，允许内存编辑', async () => {
  const unavailable = useProfiles(() => {
    throw Error('SecurityError')
  })
  assert.ok(unavailable.storageError.value)
  for (const raw of [
    '{',
    '{"version":2}',
    '{"version":1,"active":"a","profiles":[{"id":"a","policy":{}}]}',
  ]) {
    const disk = store(raw)
    const local = useProfiles(() => disk)
    local.state.value.enabled = false
    await nextTick()
    assert.ok(local.storageError.value)
    assert.equal(local.unsaved.value, true)
    assert.equal(disk.raw, raw)
  }
})
test('配额不足后可重试，保存成功前不会覆盖旧版本', async () => {
  const disk = store()
  const local = useProfiles(() => disk)
  const old = disk.raw
  disk.blocked = true
  local.state.value.name = '业务环境'
  await nextTick()
  assert.ok(local.storageError.value)
  assert.equal(disk.raw, old)
  disk.blocked = false
  local.persist()
  assert.equal(local.unsaved.value, false)
  assert.equal(useProfiles(() => disk).state.value.name, '业务环境')
})
test('多个标签页不静默覆盖已写入的更改', async () => {
  const disk = store()
  const first = useProfiles(() => disk),
    second = useProfiles(() => disk)
  first.state.value.name = '版本一'
  await nextTick()
  second.state.value.name = '版本二'
  await nextTick()
  assert.match(second.storageError.value, /其他标签页/)
  assert.equal(useProfiles(() => disk).state.value.name, '版本一')
  assert.equal(second.state.value.name, '版本二')
})
test('拒绝重名，删除最后一份策略后保持可编辑空白状态', async () => {
  const disk = store()
  const p = useProfiles(() => disk)
  assert.equal(p.add(clone(sample)), false)
  p.removeProfile(p.activeId.value)
  await nextTick()
  const restored = useProfiles(() => disk)
  assert.equal(restored.profiles.value.length, 1)
  assert.deepEqual(restored.state.value, emptyPolicy())
})
test('IPv6 压缩、主机位、双栈重复与协议栈兼容', () => {
  const p = clone(sample)
  assert.equal(emptyPolicy().ip_stack, 'dual')
  delete p.ip_stack
  assert.deepEqual(parsePolicy(serialize(p)), p)
  p.ip_stack = 'dual'
  p.whitelist.push({ address: '2001:db8::1', enabled: true, comment: '' })
  p.rules[0].allow_ips = ['::1', '2001:db8:2::/64', '2001:db8::192.0.2.1', '192.0.2.30']
  assert.deepEqual(validate(p), [])
  for (const ip of [
    '2001:0DB8:0:0:0:0:0:1/128',
    '::ffff:c000:201',
    'fe80::1%eth0',
    '::/0',
    '1::1::',
    '::1/129',
    '1:2:3:4:5:6:7:8:9',
    '2001:db8::1/64',
    '1:::',
    '::1/0128',
  ]) {
    p.rules[0].allow_ips = [ip]
    assert.ok(validate(p).length, ip)
  }
  p.rules[0].allow_ips = ['::/1', '8000::/1']
  assert.match(validate(p)[0], /整个 IPv6/)
  delete p.rules[0].allow_ips
  p.update.source = 'github-v2'
  assert.ok(validate(p).length)
  p.ip_stack = 'ipv4'
  assert.deepEqual(validate(p), [])
  assert.ok(validate({ ...p, ip_stack: 'auto' }).length)
})
test('老策略和浏览器存档合并规则白名单，保留作用域及 IPv6 等价写法', () => {
  const p = clone(sample)
  delete p.whitelist[0].scope
  p.rules[0].allow_ips = ['2001:db8::a', '192.0.2.60']
  p.rules[1].allow_ips = ['2001:0db8::a/128']
  const next = parsePolicy(serialize(p))
  assert.deepEqual(next.whitelist[2].rule_ids, [p.rules[0].id, p.rules[1].id])
  assert.equal(next.whitelist[0].scope, 'all')
  assert.equal(next.rules[0].allow_ips, undefined)
  const local = useProfiles(() =>
    store(JSON.stringify({ version: 1, active: 'x', profiles: [{ id: 'x', policy: p }] })),
  )
  assert.deepEqual(local.state.value, next)
  const dropped = withoutRule(next, p.rules[0].id)
  assert.equal(dropped.whitelist.length, 3)
  assert.deepEqual(dropped.whitelist[2].rule_ids, [p.rules[1].id])
  assert.equal(applicable(dropped, p.rules[2].id).length, 2)
})
test('按规则检查授权、全网覆盖、空白名单及无效引用', () => {
  const p = clone(sample)
  const [a, b] = p.rules
  a.mode = 'whitelist-only'
  a.regions = []
  const entry = p.whitelist[0]
  p.whitelist = [entry]
  entry.scope = 'selected'
  entry.rule_ids = [a.id, b.id]
  assert.deepEqual(validate(p), [])
  assert.equal(applicable(p, p.rules[2].id).length, 0)
  for (const ids of [[], [a.id, a.id], ['bad'], [b.id]]) {
    entry.rule_ids = ids
    assert.ok(validate(p).length)
  }
  entry.rule_ids = [a.id]
  entry.enabled = false
  assert.ok(validate(p).length)
  entry.enabled = true
  entry.scope = 'all'
  assert.ok(validate(p).length)
  entry.scope = 'selected'
  entry.address = '::/1'
  p.whitelist.push({ ...entry, address: '8000::/1', rule_ids: [b.id] })
  assert.deepEqual(validate(p), [])
  p.whitelist[1].rule_ids = [a.id]
  assert.match(validate(p)[0], /整个 IPv6/)
})
