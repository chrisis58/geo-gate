<script setup lang="ts">
import { ref } from 'vue'
import RegionPicker from './RegionPicker.vue'
import Dialog from './Dialog.vue'
import { clone, type Rule, type Policy, type Entry, splitList, validate } from './policy'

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
    : { address: '', comment: '', enabled: true },
)
const ports = ref(rule.value.ports.join(', '))
const proto = ref<'tcp' | 'udp' | 'both'>(
  rule.value.protocols.length === 2 ? 'both' : rule.value.protocols[0],
)
const extra = ref(rule.value.allow_ips?.join(', ') ?? '')
const error = ref('')
function save() {
  const next = clone(props.policy)
  if (isRule) {
    const r = rule.value
    r.name = r.name.trim()
    r.protocols = proto.value === 'both' ? ['tcp', 'udp'] : [proto.value]
    r.ports = splitList(ports.value).map((s) => s.replace(/\s*-\s*/g, '-'))
    if (extra.value.trim()) r.allow_ips = splitList(extra.value)
    else delete r.allow_ips
    if (!r.name || !ports.value.trim() || !r.regions.length) {
      error.value = '请填写规则名称、端口，并至少选择一个地区'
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
      <div>
        允许地区 <span class="muted">（中国大陆，可跨省选择）</span
        ><RegionPicker v-model="rule.regions" />
      </div>
      <div class="pair">
        <label
          >执行模式<select v-model="rule.mode">
            <option value="enforce">拦截</option>
            <option value="log-only">仅记录日志</option>
          </select></label
        >
        <label
          >规则白名单（可选）<input v-model="extra" placeholder="IPv4 / IPv6 / CIDR，多个用逗号分隔"
        /></label>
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
      <label class="inline"><input type="checkbox" v-model="ip.enabled" />启用此地址</label>
    </div>
    <template #actions>
      <div v-if="error" class="form-error" role="alert">{{ error }}</div>
      <button class="btn" @click="emit('close')">取消</button>
      <button class="btn primary" @click="save">{{ isRule ? '保存规则' : '保存地址' }}</button>
    </template>
  </Dialog>
</template>
