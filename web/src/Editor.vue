<script setup lang="ts">
import { computed, ref } from 'vue'
import RegionPicker from './RegionPicker.vue'
import Dialog from './Dialog.vue'
import { clone, type Rule, type Policy, type Entry, splitList, validate, applicable } from './policy'

const props = defineProps<{ policy: Policy; kind: 'rule' | 'ip'; index: number; copy?: boolean }>()
const emit = defineEmits<{ save: [Policy]; close: [] }>()
const old = props.index >= 0
const isRule = props.kind === 'rule'
const rule = ref<Rule>(
  old && isRule
    ? clone(props.policy.rules[props.index])
    : {
        name: '',
        id: '',
        protocols: ['tcp'],
        enabled: true,
        mode: 'log-only',
        regions: [],
        ports: [],
      },
)
if (!old || props.copy) rule.value.id = 'r-' + crypto.getRandomValues(new Uint32Array(3)).join('-')
if (props.copy) {
  rule.value.enabled = false
  rule.value.name = rule.value.name.slice(0, 60) + ' 副本'
}
const ip = ref<Entry>(
  !isRule && old
    ? clone(props.policy.whitelist[props.index])
    : { address: '', comment: '', enabled: true, scope: 'selected', rule_ids: [] },
)
const ports = ref(rule.value.ports.join(', '))
const proto = ref<'tcp' | 'udp' | 'both'>(
  rule.value.protocols.length === 2 ? 'both' : rule.value.protocols[0],
)
const granted = computed(() => applicable(props.policy, rule.value.id))
const scopeIds = ref(ip.value.rule_ids ?? [])
const only = computed(() => rule.value.mode === 'whitelist-only')
const filter = ref('')
const choices = computed(() =>
  props.policy.rules.filter((r) =>
    [r.name, r.id, r.protocols.join(' '), ...r.ports]
      .join(' ')
      .toLowerCase()
      .includes(filter.value.trim().toLowerCase()),
  ),
)
const error = ref('')
function save() {
  const next = clone(props.policy)
  if (isRule) {
    const r = clone(rule.value)
    r.name = r.name.trim()
    r.protocols = proto.value === 'both' ? ['tcp', 'udp'] : [proto.value]
    r.ports = splitList(ports.value).map((s) => s.replace(/\s*-\s*/g, '-'))
    if (only.value) r.regions = []
    if (!r.name || !ports.value.trim()) {
      error.value = '请填写规则名称和端口'
      return
    }
    if (!only.value && !r.regions.length) {
      error.value = '请至少选择一个地区'
      return
    }
    if (old && !props.copy) next.rules[props.index] = r
    else next.rules.unshift(r)
  } else {
    ip.value.address = ip.value.address.trim()
    if (!ip.value.address) {
      error.value = '请输入 IPv4 / IPv6 或 CIDR'
      return
    }
    if (ip.value.scope === 'selected') {
      if (!scopeIds.value.length) {
        error.value = '请至少选择一条规则'
        return
      }
      ip.value.rule_ids = [...scopeIds.value]
    } else delete ip.value.rule_ids
    if (old) next.whitelist[props.index] = ip.value
    else next.whitelist.unshift(ip.value)
  }
  error.value = validate(next)[0]
  if (!error.value) emit('save', next)
}
</script>
<template>
  <Dialog
    :title="(copy ? '复制' : old ? '编辑' : '添加') + (isRule ? '规则' : '白名单地址')"
    :wide="isRule"
    @close="emit('close')"
  >
    <div class="fields" v-if="isRule">
      <label
        >规则名称<input autofocus v-model="rule.name" maxlength="64" placeholder="例如：管理后台"
      /></label>
      <div class="pair">
        <label
          >协议<select v-model="proto">
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="both">TCP + UDP</option>
          </select></label
        >
        <label>目标端口<input v-model="ports" placeholder="80, 443, 9000-9010" /></label>
      </div>
      <label
        >执行模式<select v-model="rule.mode">
          <option value="enforce">拦截</option>
          <option value="log-only">仅记录日志</option>
          <option value="whitelist-only">仅白名单</option>
        </select></label
      >
      <div v-if="!only">
        允许地区 <span class="muted">（中国大陆，可跨省选择）</span>
        <RegionPicker v-model="rule.regions" />
      </div>
      <div v-else class="note" :class="{ warning: !granted.length }">
        <span v-if="granted.length"
          >忽略地区，只有适用于此规则的白名单地址可新建连接。保存后清除原地区选择。</span
        >
        <span v-else
          >尚无可用地址。可先取消勾选「启用规则」并保存，前往「IP
          白名单」授权后再启用。停用期间此端口不受本规则保护。</span
        >
      </div>
      <div class="grant-info">
        生效白名单 · {{ granted.length }} 个地址<span class="muted">在「IP 白名单」统一管理</span>
        <div v-if="granted.length" class="grant-addresses">
          {{
            granted
              .slice(0, 4)
              .map((e) => e.address)
              .join('、')
          }}{{ granted.length > 4 ? ' 等' : '' }}
        </div>
      </div>
      <label class="inline"
        ><input type="checkbox" v-model="rule.enabled" />启用规则<span class="muted" v-if="copy"
          >副本默认停用，开启前请检查端口冲突。</span
        ></label
      >
    </div>
    <div v-else class="fields">
      <label
        >IPv4 / IPv6 地址或 CIDR<input
          autofocus
          v-model="ip.address"
          placeholder="例如：192.0.2.10 或 2001:db8::/64"
      /></label>
      <label
        >备注（可选）<input maxlength="120" v-model="ip.comment" placeholder="例如：办公网络"
      /></label>
      <fieldset class="scope-field">
        <legend>生效范围</legend>
        <div class="scope-tabs">
          <label class="inline"
            ><input type="radio" name="scope" value="selected" v-model="ip.scope" />指定规则</label
          >
          <label class="inline"
            ><input type="radio" name="scope" value="all" v-model="ip.scope" />全部规则</label
          >
        </div>
        <div v-if="ip.scope === 'selected'" class="rule-selector">
          <div class="choice-header">
            已选 {{ scopeIds.length }} / {{ policy.rules.length }} 条规则
            <input
              v-if="policy.rules.length > 6"
              v-model="filter"
              type="search"
              placeholder="搜索规则或端口"
            />
          </div>
          <div class="choice-list">
            <label class="inline choice" v-for="r in choices" :key="r.id">
              <input type="checkbox" :value="r.id" v-model="scopeIds" />
              <span>{{ r.name }}<small v-if="!r.enabled"> · 已停用</small></span>
              <code>{{ r.protocols.join('/').toUpperCase() }} {{ r.ports.join(', ') }}</code>
            </label>
            <p v-if="!choices.length" class="hint">
              {{ policy.rules.length ? '没有匹配的规则' : '请先在「访问规则」中创建规则。' }}
            </p>
          </div>
        </div>
        <p v-else class="hint">适用于当前和以后新增的全部规则，包括仅白名单规则。</p>
      </fieldset>
      <label class="inline"><input type="checkbox" v-model="ip.enabled" />启用此地址</label>
    </div>
    <template #actions>
      <div v-if="error" class="form-error" role="alert">{{ error }}</div>
      <button class="btn" @click="emit('close')">取消</button>
      <button class="btn primary" @click="save">{{ isRule ? '保存规则' : '保存地址' }}</button>
    </template>
  </Dialog>
</template>
