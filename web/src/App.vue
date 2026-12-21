<script setup lang="ts">
import { computed, ref, watch, onMounted, onBeforeUnmount } from 'vue'
import {
  ShieldCheck,
  Shield,
  ShieldPlus,
  Settings2,
  FileJson2,
  FileCheck2,
  PanelLeft,
  ChevronRight,
  ChevronLeft,
  CircleHelp,
  FilePlus2,
  Upload,
  Download,
  Plus,
  Search,
  Pencil,
  Trash2,
  Copy,
  Layers3,
  MapPin,
  CircleCheckBig,
  FileText,
  LockKeyhole,
  Network,
  Globe,
  Database,
  Server,
  PanelsTopLeft,
  Radio,
  BookOpen,
  X,
  TriangleAlert,
  FileSliders,
  ChevronDown,
  FolderOpen,
  Check,
  HardDrive,
  Ban,
  Clock3,
  ArrowRight,
  Funnel,
  RefreshCw,
  Info,
} from '@lucide/vue'
import Brand from './Brand.vue'
import LocalArt from './LocalArt.vue'
import Dialog from './Dialog.vue'
import Editor from './Editor.vue'
import { useProfiles } from './profiles'
import {
  sample,
  emptyPolicy,
  clone,
  type Policy,
  type Entry,
  applicable,
  needsDatabase,
  withoutRule,
  type Rule,
  regionNames,
  parsePolicy,
  serialize,
  validate,
  warnings,
  fileLimit,
} from './policy'

const stacks = [
  { value: 'dual', label: '双栈' },
  { value: 'ipv4', label: 'IPv4' },
  { value: 'ipv6', label: 'IPv6' },
] as const
const nav = [
  {
    key: 'rule',
    name: '访问规则',
    icon: Shield,
    detail: '按来源地区、协议和目标端口管理入站访问权限。',
  },
  {
    key: 'ip',
    name: 'IP 白名单',
    icon: ShieldCheck,
    detail: '管理 IPv4 和 IPv6 地址或网段，选择允许访问的规则。',
  },
  {
    key: 'update',
    name: '更新设置',
    icon: Settings2,
    detail: '配置服务器更新 IP 数据库与重建规则的计划。',
  },
] as const
type Page = (typeof nav)[number]['key']
type Modal =
  | 'profiles'
  | 'duplicate'
  | 'removeProfile'
  | 'new'
  | 'rename'
  | 'preview'
  | 'check'
  | 'import'
  | 'delete'
  | 'guide'
  | 'export'
  | 'editor'
  | 'restore'
  | 'details'
const {
  state,
  profiles,
  activeId,
  storageError,
  retryable,
  unsaved,
  select,
  add,
  findName,
  availableName,
  removeProfile,
  onStorage,
  persist,
} = useProfiles()
const targetId = ref('')
const target = computed(() => profiles.value.find((p) => p.id === targetId.value))
const replaceImport = ref(false)
const sameName = computed(() => pending.value && findName(pending.value.name))
const sameContent = computed(
  () => sameName.value && pending.value && serialize(sameName.value.policy) === serialize(pending.value),
)
const current = ref<Page>('rule')
const active = computed(() => nav.find((n) => n.key === current.value)!)
const mobile = ref(matchMedia('(max-width: 850px)').matches)
const collapsed = ref(mobile.value)
const modal = ref<Modal>()
const name = ref('')
const pending = ref<Policy>()
const input = ref<HTMLInputElement>()
const error = ref('')
const index = ref(-1)
const duplicate = ref(false)
const query = ref('')
const protocol = ref('')
const status = ref('')
const page = ref(1)
const size = ref(10)
const toast = ref('')
const jsonBox = ref<HTMLTextAreaElement>()
let timer: number
let readVersion = 0
const json = computed(() => serialize(state.value))
const enabledRules = computed(() => state.value.rules.filter((r) => r.enabled))
const addresses = computed(() => state.value.whitelist.filter((a) => a.enabled).length)
const statCards = computed(() => [
  { label: '规则总数', n: state.value.rules.length, icon: Layers3, color: 'blue' },
  { label: '已启用规则', n: enabledRules.value.length, icon: CircleCheckBig, color: 'green' },
  {
    label: '允许地区',
    n: new Set(enabledRules.value.flatMap(regionNames)).size,
    icon: MapPin,
    color: 'purple',
  },
  { label: '白名单地址', n: addresses.value, icon: ShieldCheck, color: 'orange' },
])
const ruleNames = computed(() => new Map(state.value.rules.map((r) => [r.id, r.name])))
function scopeNames(e: Entry) {
  return e.scope === 'selected' ? e.rule_ids!.map((id) => ruleNames.value.get(id) ?? id) : ['全部规则']
}
const rows = computed(() => {
  const q = query.value.trim().toLowerCase()
  const list = current.value === 'rule' ? state.value.rules : state.value.whitelist
  return list
    .map((row, i) => ({ row, i }))
    .filter(({ row }) => {
      if (status.value && row.enabled !== (status.value === 'on')) return false
      if ('address' in row)
        return [row.address, row.comment, ...scopeNames(row)].join(' ').toLowerCase().includes(q)
      return (
        (!protocol.value || row.protocols.some((p) => p === protocol.value)) &&
        [row.name, ...row.ports, ...regionNames(row), ...row.regions.map((r) => r.province)]
          .join(' ')
          .toLowerCase()
          .includes(q)
      )
    })
})
const pages = computed(() => Math.max(1, Math.ceil(rows.value.length / size.value)))
const visible = computed(() => rows.value.slice((page.value - 1) * size.value, page.value * size.value))
const issues = computed(() => validate(state.value))
const notes = computed(() => warnings(state.value))
const titles = {
  profiles: '策略档案 · Profiles',
  duplicate: '复制策略',
  removeProfile: '删除策略',
  new: '新建策略',
  rename: '策略信息',
  preview: 'JSON 预览',
  check: '配置校验',
  import: '导入 JSON',
  delete: '确认删除',
  guide: '使用指南',
  export: '导出 JSON',
  restore: '载入示例策略',
  details: '规则详情',
  editor: '',
}
watch([query, protocol, status, size], () => {
  page.value = 1
})
watch(pages, (n) => {
  page.value = Math.min(n, page.value)
})
function showDetails(i: number) {
  index.value = i
  show('details')
}
function togglePolicy() {
  if (target.value) target.value.policy.enabled = !target.value.policy.enabled
  hide()
}
function openProfile(id: string, action: 'rename' | 'duplicate' | 'removeProfile') {
  targetId.value = id
  show(action)
  const source = target.value!.policy.name
  name.value =
    action === 'duplicate' ? availableName(Array.from(source).slice(0, 58).join('') + ' 副本') : source
}
function switchTo(id: string) {
  select(id)
  navigate('rule')
  hide()
}
function deleteProfile() {
  if (target.value) removeProfile(target.value.id)
  navigate('rule')
  hide()
  notify('已从当前浏览器删除策略')
}
function changeTime(event: Event) {
  const input = event.target as HTMLInputElement
  if (!input.validity.valid || !/^([01]\d|2[0-3]):[0-5]\d$/.test(input.value)) {
    input.value = state.value.update.time
    notify('时间无效，已保留上次设置')
  } else state.value.update.time = input.value
}
function reset() {
  query.value = ''
  status.value = ''
  protocol.value = ''
  page.value = 1
}
function hide() {
  readVersion++
  modal.value = undefined
  error.value = ''
  pending.value = undefined
}
function navigate(next: Page) {
  current.value = next
  reset()
  if (mobile.value) collapsed.value = true
}
function notify(message: string) {
  toast.value = message
  clearTimeout(timer)
  timer = window.setTimeout(() => (toast.value = ''), 3200)
}
function show(key: Modal) {
  toast.value = ''
  error.value = ''
  if (mobile.value) collapsed.value = true
  name.value = key === 'new' ? '' : state.value.name
  modal.value = key
}
function edit(i = -1, copy = false) {
  index.value = i
  duplicate.value = copy
  show('editor')
}
function save(next: Policy) {
  const first = validate(next)[0]
  if (first) {
    error.value = first
    return
  }
  state.value = next
  if (index.value < 0 || duplicate.value) reset()
  hide()
  notify('已保存到当前策略')
}
function askDelete(i: number) {
  index.value = i
  show('delete')
}
function remove() {
  const next = current.value === 'rule' ? withoutRule(state.value, detail.value.id) : clone(state.value)
  if (current.value === 'ip') next.whitelist.splice(index.value, 1)
  const issue = validate(next)[0]
  if (issue) {
    error.value = issue
    return
  }
  state.value = next
  hide()
  notify('已删除')
}
function toggle(i: number) {
  const p = clone(state.value)
  const item = current.value === 'rule' ? p.rules[i] : p.whitelist[i]
  item.enabled = !item.enabled
  const problem = validate(p)[0]
  if (problem) notify(problem)
  else state.value = p
}
function changeName() {
  const title = name.value.trim()
  if (!title) {
    error.value = '请填写策略名称'
    return
  }
  const editing = modal.value === 'rename'
  const existing = findName(title)
  if (existing && (!editing || existing.id !== targetId.value)) {
    error.value = '这个策略名称已存在，请使用其他名称'
    return
  }
  const next = modal.value === 'new' ? emptyPolicy() : clone(target.value!.policy)
  next.name = title
  const issue = validate(next)[0]
  if (issue) {
    error.value = issue
    return
  }
  if (editing) target.value!.policy = next
  else {
    if (!add(next)) {
      error.value = '无法新建策略，请检查名称和内容'
      return
    }
    navigate('rule')
  }
  hide()
}
async function read(file?: File) {
  if (!file) return
  const version = ++readVersion
  replaceImport.value = false
  pending.value = undefined
  error.value = ''
  try {
    if (file.size > fileLimit) throw Error('文件超过 2 MB，请选择更小的 JSON 文件')
    const policy = parsePolicy(await file.text())
    if (version === readVersion) pending.value = policy
  } catch (e) {
    if (version === readVersion) error.value = (e as Error).message
  }
}
function fileChange(e: Event) {
  const target = e.target as HTMLInputElement
  read(target.files?.[0])
  target.value = ''
}
function load(source: Policy) {
  const p = clone(source)
  const existing = findName(p.name)
  if (
    existing &&
    (serialize(existing.policy) === serialize(p) || (modal.value === 'import' && replaceImport.value))
  ) {
    existing.policy = p
    select(existing.id)
  } else {
    p.name = availableName(p.name)
    if (!add(p)) {
      error.value = '无法新建策略，请检查文件大小和名称'
      return
    }
  }
  navigate('rule')
  hide()
  notify('已载入 ' + p.name)
}
function download() {
  if (issues.value.length) return
  const url = URL.createObjectURL(new Blob([json.value], { type: 'application/json' }))
  const a = document.createElement('a')
  a.href = url
  a.download = 'policy.json'
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 30000)
  hide()
  notify('已生成 policy.json')
}
async function copyJSON() {
  try {
    await navigator.clipboard.writeText(json.value)
    notify('JSON 已复制')
  } catch {
    jsonBox.value?.select()
    notify('已选中 JSON，请按 Ctrl+C 或 ⌘C 复制')
  }
}
function ruleIcon(r: Rule) {
  const has = (...ports: string[]) => ports.some((p) => r.ports.includes(p))
  if (has('3306', '5432', '6379')) return Database
  if (has('80', '443')) return Globe
  if (has('53')) return Radio
  if (has('8080', '8443')) return PanelsTopLeft
  return r.protocols.length === 2 ? Network : Server
}
const detail = computed(() => state.value.rules[index.value])
const linked = computed(() =>
  state.value.whitelist.filter((e) => e.scope === 'selected' && e.rule_ids!.includes(detail.value.id)),
)
const orphaned = computed(() => linked.value.filter((e) => e.rule_ids!.length === 1))
function resize() {
  const small = matchMedia('(max-width: 850px)').matches
  if (small !== mobile.value) collapsed.value = mobile.value = small
}
function unload(e: BeforeUnloadEvent) {
  if (unsaved.value) {
    e.preventDefault()
    e.returnValue = true
  }
}
onMounted(() => {
  window.addEventListener('storage', onStorage)
  window.addEventListener('resize', resize)
  window.addEventListener('beforeunload', unload)
})
onBeforeUnmount(() => {
  window.removeEventListener('storage', onStorage)
  window.removeEventListener('resize', resize)
  window.removeEventListener('beforeunload', unload)
  clearTimeout(timer)
})
</script>
<template>
  <div class="app" :class="{ collapsed }">
    <div class="veil" v-if="mobile && !collapsed" @click="collapsed = true"></div>
    <aside>
      <div class="logo-wrap">
        <Brand /><button v-if="mobile" class="icon" @click="collapsed = true" aria-label="收起导航">
          <X />
        </button>
      </div>
      <nav>
        <small>策略管理</small>
        <button
          v-for="n in nav"
          :key="n.key"
          :class="{ active: current === n.key }"
          @click="navigate(n.key)"
        >
          <component :is="n.icon" />{{ n.name }}
        </button>
        <small>配置工具</small>
        <button @click="show('profiles')">
          <FolderOpen />策略档案<span class="profile-count">{{ profiles.length }}</span>
        </button>
        <button @click="show('preview')"><FileJson2 />JSON 预览</button>
        <button @click="show('check')"><FileCheck2 />配置校验</button>
        <button @click="show('new')"><FilePlus2 />新建策略</button>
      </nav>
      <div class="privacy">
        <strong><LockKeyhole />本地模式</strong>
        <p>策略保存在当前浏览器，<br />不会上传至服务器。</p>
        <LocalArt />
      </div>
    </aside>
    <div class="workspace">
      <div class="top">
        <button class="icon" @click="collapsed = !collapsed" aria-label="切换导航"><PanelLeft /></button
        ><b class="divider"></b>
        <div class="crumb"><span>策略管理</span><ChevronRight />{{ active.name }}</div>
        <div class="spacer"></div>
        <div class="save-state" :class="{ failed: storageError }">
          <template v-if="storageError"><TriangleAlert />本地保存异常</template>
          <template v-else><Check />已保存至本地</template>
        </div>
        <button
          class="text-button policy"
          @click="show('profiles')"
          aria-label="切换策略"
          :title="'当前策略：' + state.name"
        >
          <FileSliders /><span>{{ state.name }}</span
          ><ChevronDown />
        </button>
        <b class="divider"></b>
        <button class="text-button" aria-label="使用指南" @click="show('guide')">
          <CircleHelp /><span class="help-label">使用指南</span>
        </button>
      </div>
      <main>
        <div v-if="storageError" class="note warning storage-alert" role="alert">
          <TriangleAlert /><span>{{ storageError }}</span>
          <button v-if="retryable" class="link" @click="persist">重试</button>
        </div>
        <div class="heading">
          <div>
            <h1>{{ active.name }}</h1>
            <p>{{ active.detail }}</p>
          </div>
          <div class="actions">
            <button class="btn" @click="show('import')"><Upload />导入 JSON</button>
            <button class="btn primary" @click="show('export')"><Download />导出 JSON</button>
          </div>
        </div>
        <div class="note warning" v-if="!state.enabled">
          <Ban />整份策略已停用，所有规则均暂停执行。<button class="link" @click="state.enabled = true">
            启用策略
          </button>
        </div>
        <section v-if="current === 'rule'" class="stats card">
          <div v-for="s in statCards" :key="s.label">
            <div :class="['stat-icon', s.color]"><component :is="s.icon" /></div>
            <div>
              <span>{{ s.label }}</span><strong>{{ s.n }}</strong>
            </div>
          </div>
        </section>
        <section v-if="current !== 'update'" class="card listing">
          <div v-if="current === 'rule'" class="stack-picker">
            <div class="stack-label"><Network />地域匹配</div>
            <div class="stack-options" role="group" aria-label="地域匹配协议栈">
              <button
                v-for="item in stacks"
                :key="item.value"
                :aria-pressed="(state.ip_stack ?? 'ipv4') === item.value"
                :disabled="state.update.source === 'github-v2' && item.value !== 'ipv4'"
                @click="state.ip_stack = item.value"
              >
                {{ item.label }}
              </button>
            </div>
            <span v-if="enabledRules.length && enabledRules.every((r) => r.mode === 'whitelist-only')"
              >仅白名单规则不使用地域匹配，IPv4 和 IPv6 地址均可授权。</span
            >
            <span v-else-if="state.update.source === 'github-v2'"
              >固定快照仅支持 IPv4。请先在更新设置中切换至最新库。</span
            >
            <span v-else-if="state.ip_stack === 'dual'"
              >IPv4 和 IPv6 分别匹配地区，归属不明的地址需列入白名单才能通过拦截规则。</span
            >
            <span v-else
              >拦截模式下，{{
                state.ip_stack === 'ipv6' ? 'IPv4' : 'IPv6'
              }}
              新连接仅允许白名单访问。</span
            >
          </div>
          <div class="toolbar">
            <button class="btn primary" @click="edit()">
              <Plus />{{ current === 'rule' ? '添加规则' : '添加地址' }}
            </button>
            <div class="spacer"></div>
            <div class="search">
              <Search /><input
                type="search"
                v-model="query"
                :placeholder="current === 'rule' ? '搜索规则名称、端口或地区' : '搜索地址、备注或规则'"
                aria-label="搜索列表"
              />
            </div>
            <select v-if="current === 'rule'" v-model="protocol" aria-label="协议筛选">
              <option value="">全部协议</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <select v-model="status" aria-label="状态筛选">
              <option value="">全部状态</option>
              <option value="on">已启用</option>
              <option value="off">已停用</option>
            </select>
          </div>
          <div class="table-wrap">
            <table :class="{ rules: current === 'rule' }">
              <thead>
                <tr>
                  <template v-if="current === 'rule'"
                    ><th>规则名称</th>
                    <th>协议</th>
                    <th>目标端口</th>
                    <th>允许来源</th>
                    <th>执行模式</th></template
                  >
                  <template v-else
                    ><th>IP 地址 / CIDR</th>
                    <th>备注</th>
                    <th>生效范围</th></template
                  >
                  <th>启用</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="{ row, i } in visible" :key="i">
                  <template v-if="'ports' in row">
                    <td>
                      <button class="rulename" @click="showDetails(i)" :title="row.name">
                        <component :is="ruleIcon(row)" /><strong>{{ row.name }}</strong>
                      </button>
                    </td>
                    <td>
                      <div class="chips">
                        <span v-for="p in row.protocols" :key="p" :class="['proto', p]">{{
                          p.toUpperCase()
                        }}</span>
                      </div>
                    </td>
                    <td>
                      <span class="port" :title="row.ports.join(', ')">{{ row.ports.join(', ') }}</span>
                    </td>
                    <td>
                      <button v-if="row.mode === 'whitelist-only'" class="link" @click="showDetails(i)">
                        {{ applicable(state, row.id).length }} 个白名单地址
                      </button>
                      <button
                        v-else
                        class="chips area-chips"
                        :title="regionNames(row).join('、')"
                        @click="showDetails(i)"
                      >
                        <span v-for="r in regionNames(row).slice(0, 2)" :key="r">{{ r }}</span>
                        <span v-if="regionNames(row).length > 2" class="more"
                          >+{{ regionNames(row).length - 2 }}</span
                        >
                      </button>
                    </td>
                    <td>
                      <span class="mode" :class="row.mode"
                        ><template v-if="row.mode === 'enforce'"><ShieldCheck />拦截</template
                        ><template v-else-if="row.mode === 'whitelist-only'"
                          ><LockKeyhole />仅白名单</template
                        ><template v-else><FileText />仅日志</template></span
                      >
                    </td>
                  </template>
                  <template v-else
                    ><td>
                      <span class="port ip-address" :title="row.address">{{ row.address }}</span>
                    </td>
                    <td>{{ row.comment || '—' }}</td>
                    <td>
                      <div class="chips scopes" :title="scopeNames(row).join('、')">
                        <span v-if="row.scope !== 'selected'" class="all-scope"><Globe />全部规则</span>
                        <template v-else
                          ><span v-for="(n, j) in scopeNames(row).slice(0, 2)" :key="j">{{ n }}</span>
                          <span class="more" v-if="row.rule_ids!.length > 2"
                            >+{{ row.rule_ids!.length - 2 }}</span
                          ></template
                        >
                      </div>
                    </td></template
                  >
                  <td>
                    <button
                      class="switch"
                      role="switch"
                      :aria-checked="row.enabled"
                      :aria-label="'切换' + ('name' in row ? row.name : row.address)"
                      @click="toggle(i)"
                    ></button>
                  </td>
                  <td>
                    <div class="row-actions">
                      <button class="icon" @click="edit(i)" title="编辑" aria-label="编辑">
                        <Pencil />
                      </button>
                      <button
                        v-if="'ports' in row"
                        class="icon"
                        @click="edit(i, true)"
                        title="复制"
                        aria-label="复制"
                      >
                        <Copy />
                      </button>
                      <button class="icon remove" @click="askDelete(i)" title="删除" aria-label="删除">
                        <Trash2 />
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-if="!rows.length" class="empty">
            <Funnel v-if="query || status || protocol" /><ShieldPlus v-else />
            <h3>
              {{
                query || status || protocol
                  ? '没有匹配的记录'
                  : current === 'rule'
                    ? '还没有访问规则'
                    : '还没有白名单地址'
              }}
            </h3>
            <button v-if="query || status || protocol" class="link" @click="reset">清除筛选</button>
            <button v-else class="link" @click="edit()">
              添加第一条{{ current === 'rule' ? '规则' : '地址' }}
            </button>
          </div>
          <div class="pagination">
            <span>共 {{ rows.length }} 条{{ current === 'rule' ? '规则' : '地址' }}</span>
            <div class="spacer"></div>
            <select v-model.number="size" aria-label="每页条数">
              <option v-for="s in [5, 10, 20, 50]" :key="s" :value="s">{{ s }} 条 / 页</option>
            </select>
            <button class="icon" aria-label="上一页" :disabled="page === 1" @click="page--">
              <ChevronLeft />
            </button>
            <button
              v-for="n in pages > 5 ? [page] : Array.from({ length: pages }, (_, i) => i + 1)"
              :key="n"
              :class="['num', { selected: n === page }]"
              @click="page = n"
            >
              {{ n }}
            </button>
            <span v-if="pages > 5">/ {{ pages }}</span>
            <button class="icon" aria-label="下一页" :disabled="page === pages" @click="page++">
              <ChevronRight />
            </button>
          </div>
        </section>
        <section v-else class="card settings">
          <h2><RefreshCw />IP 数据库更新</h2>
          <p class="stack-summary" v-if="!needsDatabase(state)">
            当前没有启用的地域规则。服务器将保留更新设置，暂不下载 IP 库或启动更新定时器。
          </p>
          <p v-else class="stack-summary">
            {{
              state.ip_stack === 'dual'
                ? 'IPv4 和 IPv6 库全部校验通过后一起生效。'
                : state.ip_stack === 'ipv6'
                  ? '仅更新 IPv6 库。'
                  : '仅更新 IPv4 库。'
            }}可在访问规则中切换地域匹配协议栈。
          </p>
          <div class="fields">
            <label class="inline"
              ><input type="checkbox" v-model="state.update.enabled" />启用定时更新</label
            >
            <label
              >数据来源<select v-model="state.update.source">
                <option value="github">GitHub · ip2region</option>
                <option value="gitee">Gitee · ip2region</option>
                <option value="github-v2" :disabled="(state.ip_stack ?? 'ipv4') !== 'ipv4'">
                  GitHub · v2.7.0 固定快照（仅 IPv4）
                </option>
              </select></label
            >
            <div class="pair">
              <label
                >更新频率<select v-model="state.update.frequency" :disabled="!state.update.enabled">
                  <option value="daily">每天</option>
                  <option value="weekly">每周一</option>
                </select></label
              >
              <label
                >服务器本地时间<input
                  type="time"
                  required
                  :value="state.update.time"
                  @change="changeTime"
                  :disabled="!state.update.enabled"
              /></label>
            </div>
            <p v-if="!state.update.time" class="form-error">请补全更新时间。</p>
            <div class="note">
              <Clock3 />服务器在 geogate confirm 确认成功后同步定时计划。网页不会连接服务器。
            </div>
          </div>
        </section>
        <p class="footnote" v-if="current !== 'update'">
          <Info />{{
            current === 'rule'
              ? '未列出的端口不受本策略限制。仅日志模式记录未命中的访问，不拦截流量。'
              : '“全部规则”包含以后新增的规则。“指定规则”只授权勾选的规则，停用地址会撤销这项授权。'
          }}
        </p>
      </main>
    </div>
    <Editor
      v-if="modal === 'editor'"
      :policy="state"
      :kind="current === 'ip' ? 'ip' : 'rule'"
      :index="index"
      :copy="duplicate"
      @save="save"
      @close="hide"
    />
    <Dialog
      v-else-if="modal"
      :key="modal"
      :title="titles[modal]"
      :wide="modal === 'preview' || modal === 'profiles'"
      @close="hide"
    >
      <template v-if="modal === 'profiles'">
        <div class="profiles-head">
          <span>共 {{ profiles.length }} 份策略</span>
          <button class="btn primary" @click="show('new')"><Plus />新建策略</button>
        </div>
        <div class="profile-list">
          <div v-for="p in profiles" :key="p.id" :class="['profile-row', { chosen: p.id === activeId }]">
            <button class="pick-profile" @click="switchTo(p.id)" :aria-label="'切换到' + p.policy.name">
              <span class="profile-mark"><FileSliders /></span>
              <span class="profile-label">
                <span class="profile-title"
                  ><strong>{{ p.policy.name }}</strong>
                  <small v-if="p.id === activeId">当前</small>
                </span>
                <span class="profile-meta"
                  >{{ p.policy.rules.length }} 条规则 · {{ p.policy.whitelist.length }} 个白名单地址{{
                    p.policy.enabled ? '' : ' · 已停用'
                  }}</span
                >
              </span>
            </button>
            <div class="row-actions">
              <button
                class="icon"
                :aria-label="'编辑策略 ' + p.policy.name"
                title="重命名或切换总开关"
                @click="openProfile(p.id, 'rename')"
              >
                <Pencil />
              </button>
              <button
                class="icon"
                :aria-label="'复制策略 ' + p.policy.name"
                title="复制策略"
                @click="openProfile(p.id, 'duplicate')"
              >
                <Copy />
              </button>
              <button
                class="icon remove"
                :aria-label="'删除策略 ' + p.policy.name"
                title="删除策略"
                @click="openProfile(p.id, 'removeProfile')"
              >
                <Trash2 />
              </button>
            </div>
          </div>
        </div>
        <div class="note" :class="{ warning: storageError }">
          <HardDrive />{{
            storageError || '自动保存到此浏览器。清除站点数据会移除所有本地策略，请定期导出备份。'
          }}
        </div>
      </template>
      <template v-else-if="modal === 'removeProfile' && target">
        <p>确定从本机删除「{{ target.policy.name }}」及其全部规则和白名单吗？此操作无法撤销。</p>
        <p class="hint" v-if="profiles.length === 1">删除最后一份策略后将新建一份空白策略。</p>
      </template>
      <template v-else-if="modal === 'import'">
        <input hidden type="file" ref="input" accept=".json,application/json" @change="fileChange" />
        <button
          class="drop"
          @click="input?.click()"
          @dragover.prevent
          @drop.prevent="read($event.dataTransfer?.files[0])"
        >
          <Upload /><strong>选择或拖入 JSON 文件</strong><span>GeoGate v1 · 最大 2 MB</span>
        </button>
        <p v-if="pending" class="summary">
          {{ pending.name }} · {{ pending.rules.length }} 条规则 ·
          {{ pending.whitelist.length }} 个白名单地址
        </p>
        <p v-if="sameContent" class="hint">已有相同名称和内容的策略，确认后将切换到该策略。</p>
        <div v-else-if="pending && sameName" class="fields">
          <label class="inline"
            ><input type="radio" name="import" v-model="replaceImport" :value="false" />另存为「{{
              availableName(pending.name)
            }}」</label
          >
          <label class="inline"
            ><input
              type="radio"
              name="import"
              v-model="replaceImport"
              :value="true"
            />替换本地同名策略「{{ sameName.policy.name }}」</label
          >
          <p class="note warning" v-if="replaceImport">
            <TriangleAlert />确认后将覆盖该策略原有的规则、白名单和更新设置。
          </p>
        </div>
        <p v-else class="hint">导入后将保存为独立的本地策略，保留其他配置。</p>
      </template>
      <template v-else-if="modal === 'new' || modal === 'rename' || modal === 'duplicate'">
        <div class="fields">
          <label
            >策略名称<input
              autofocus
              v-model="name"
              placeholder="输入策略名称"
              maxlength="64"
              @keyup.enter="changeName"
          /></label>
          <p v-if="modal === 'new'" class="hint">新建独立的空白策略，保留之前的所有配置。</p>
          <p v-else-if="modal === 'duplicate'" class="hint">
            复制所有规则、白名单及更新设置。修改副本不会影响原策略。
          </p>
          <p v-else-if="target" class="hint">
            总开关：{{
              target.policy.enabled ? '已启用' : '已停用'
            }}。可在下方切换，保留各条规则的启用状态。
          </p>
        </div>
      </template>
      <template v-else-if="modal === 'preview'">
        <p class="summary">policy.json · v1 · {{ state.rules.length }} 条规则</p>
        <textarea
          ref="jsonBox"
          aria-label="JSON 内容"
          readonly
          spellcheck="false"
          :value="json"
        ></textarea>
      </template>
      <template v-else-if="modal === 'check' || modal === 'export'">
        <div class="note" :class="issues.length ? 'problem' : 'success'">
          <FileCheck2 />{{ issues.length ? '请先修正以下问题' : '配置格式与规则校验通过' }}
        </div>
        <p class="summary">
          {{ state.name }} · {{ state.rules.length }} 条规则 · {{ state.whitelist.length }} 个白名单地址
        </p>
        <div class="note problem" v-for="e in issues" :key="e"><Ban />{{ e }}</div>
        <div class="note warning" v-for="n in notes" :key="n"><TriangleAlert />{{ n }}</div>
        <p class="hint">仅检查策略文件，未连接服务器。下载 policy.json 不会改变防火墙。</p>
      </template>
      <template v-else-if="modal === 'delete'"
        ><p>确定删除「{{ current === 'rule' ? detail.name : state.whitelist[index].address }}」吗？</p>
        <div v-if="current === 'rule' && linked.length" class="note warning">
          <TriangleAlert /><span
            >将解除 {{ linked.length }} 条白名单关联。<template v-if="orphaned.length"
              >以下 {{ orphaned.length }} 个地址仅关联此规则，将一并删除：{{
                orphaned.map((e) => e.address).join('、')
              }}。</template
            >其他授权保持不变。</span
          >
        </div>
        <p v-else-if="current === 'ip'" class="hint">
          生效范围 · {{ scopeNames(state.whitelist[index]).join('、') }}
        </p>
      </template>
      <template v-else-if="modal === 'details'">
        <h3>{{ detail.name }}</h3>
        <dl>
          <dt>协议 / 端口</dt>
          <dd>{{ detail.protocols.join(' + ').toUpperCase() }} · {{ detail.ports.join(', ') }}</dd>
          <dt>允许地区</dt>
          <dd>{{ regionNames(detail).join('、') || '不按地区放行' }}</dd>
          <dt>生效白名单</dt>
          <dd>
            {{
              applicable(state, detail.id)
                .map((e) => e.address)
                .join(', ') || '无'
            }}
          </dd>
          <dt>执行模式</dt>
          <dd>
            {{
              detail.mode === 'enforce'
                ? '拦截'
                : detail.mode === 'whitelist-only'
                  ? '仅白名单'
                  : '仅日志'
            }}
            ·
            {{ detail.enabled ? '已启用' : '已停用' }}
          </dd>
        </dl>
      </template>
      <template v-else-if="modal === 'restore'"
        >载入示例将保留当前配置。如有同名但内容不同的策略，将另存一份示例。</template
      >
      <template v-else-if="modal === 'guide'">
        <div class="guide">
          <h3><BookOpen />从浏览器到服务器</h3>
          <p>1. 点击顶部策略名称或「策略档案」切换、复制、重命名和删除策略。新建的策略彼此独立。</p>
          <p>
            2. 设置允许地区、端口与协议。相同协议下已启用的端口不可重叠。在「IP
            白名单」中按规则授权。仅白名单模式只允许授权地址新建连接。
          </p>
          <p>
            3.
            已确认的编辑自动保存在当前浏览器，重新打开时恢复上次选中的策略。导出只包含当前策略。更换设备或清理浏览器数据前请分别备份。
          </p>
          <p class="note">
            <Info />上传后先用 geogate check 检查。运行 geogate apply 后，请在 60
            秒内执行输出的确认命令，超时未确认将自动回滚。
          </p>
        </div>
      </template>
      <p v-if="error" role="alert" class="form-error">{{ error }}</p>
      <template #actions>
        <button v-if="modal === 'guide'" class="link left" @click="show('restore')">重新载入示例</button>
        <button v-if="modal === 'rename'" class="link left" @click="togglePolicy">
          {{ target?.policy.enabled ? '停用策略' : '启用策略' }}
        </button>
        <button class="btn" @click="hide">
          {{ ['preview', 'check', 'guide', 'details', 'profiles'].includes(modal) ? '关闭' : '取消' }}
        </button>
        <button
          v-if="modal === 'import'"
          class="btn primary"
          :disabled="!pending"
          @click="pending && load(pending)"
        >
          确认导入
        </button>
        <button v-if="modal === 'new' || modal === 'rename'" class="btn primary" @click="changeName">
          {{ modal === 'new' ? '确认新建' : '保存' }}
        </button>
        <button v-if="modal === 'restore'" class="btn primary" @click="load(sample)">确认载入</button>
        <button v-if="modal === 'duplicate'" class="btn primary" @click="changeName">确认复制</button>
        <button v-if="modal === 'removeProfile'" class="btn danger" @click="deleteProfile">
          确认删除策略
        </button>
        <button v-if="modal === 'delete'" class="btn danger" @click="remove">确认删除</button>
        <button v-if="modal === 'details'" class="btn primary" @click="edit(index)">编辑规则</button>
        <button v-if="modal === 'preview'" class="btn" @click="copyJSON"><Copy />复制</button>
        <button
          v-if="modal === 'preview' || modal === 'check'"
          class="btn primary"
          @click="show('export')"
        >
          导出 JSON<ArrowRight />
        </button>
        <button
          v-if="modal === 'export'"
          class="btn primary"
          :disabled="!!issues.length"
          @click="download"
        >
          <Download />下载 policy.json
        </button>
      </template>
      <div v-if="toast" class="dialog-toast" role="status">{{ toast }}</div>
    </Dialog>
    <div v-if="toast && !modal" class="toast" role="status">{{ toast }}</div>
  </div>
</template>
