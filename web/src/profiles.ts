import { computed, ref, watch } from 'vue'
import { clone, emptyPolicy, sample, validate, unifyWhitelist, type Policy } from './policy'

export const profileKey = 'geo-gate.profiles.v1'
type Profile = { id: string; policy: Policy }
type Workspace = { version: 1; active: string; profiles: Profile[] }

function entry(policy: Policy): Profile {
  const id = crypto.getRandomValues(new Uint32Array(4)).join('-')
  return { id, policy: clone(policy) }
}
function initial(): Workspace {
  const p = entry(sample)
  return { version: 1, active: p.id, profiles: [p] }
}
export function decodeWorkspace(raw: string): Workspace {
  const data = JSON.parse(raw)
  if (data?.version !== 1 || !Array.isArray(data.profiles)) throw Error('版本不匹配')
  const ids = new Set<string>()
  const names = new Set<string>()
  for (const p of data.profiles) {
    if (
      typeof p?.id !== 'string' ||
      !p.id ||
      ids.has(p.id) ||
      validate(p.policy).length ||
      names.has(p.policy.name.trim())
    )
      throw Error('无效的 Profile')
    p.policy = unifyWhitelist(p.policy)
    ids.add(p.id)
    names.add(p.policy.name.trim())
  }
  if (!ids.has(data.active)) throw Error('缺少当前 Profile')
  return data
}

// 每次把 Profile 列表和选中项一起写入，防止两者脱节。失败时保留内存版本和旧存档。
export function useProfiles(
  storage: () => Pick<Storage, 'getItem' | 'setItem'> = () => window.localStorage,
) {
  const workspace = ref<Workspace>(initial())
  const storageError = ref('')
  const retryable = ref(false)
  const unsaved = ref(false)
  let last: string | null = null
  let unreadable = false
  try {
    last = storage().getItem(profileKey)
    if (last !== null) workspace.value = decodeWorkspace(last)
  } catch {
    unreadable = true
    storageError.value = '浏览器存储不可用或存档格式异常。已保留原存档，本次更改只在内存中，请导出备份。'
  }
  const profiles = computed(() => workspace.value.profiles)
  const activeId = computed(() => workspace.value.active)
  const current = computed(() => profiles.value.find((p) => p.id === activeId.value)!)
  const state = computed({
    get: () => current.value.policy,
    set: (value: Policy) => {
      current.value.policy = value
    },
  })
  const conflict = '其他标签页已更改本地策略。自动保存已暂停，请先导出本页修改，再刷新载入最新版本。'
  function persist() {
    if (unreadable) return
    retryable.value = false
    try {
      const store = storage()
      if (store.getItem(profileKey) !== last) {
        storageError.value = conflict
        return
      }
      if (validate(state.value).length) {
        storageError.value = '当前配置未通过校验，本地存档未改动。请检查并修正配置。'
        return
      }
      const raw = JSON.stringify(workspace.value)
      store.setItem(profileKey, raw)
      last = raw
      storageError.value = ''
      unsaved.value = false
    } catch {
      retryable.value = true
      storageError.value = '无法写入浏览器，可能空间不足或存储受限。请导出备份，本次更改仍在内存中。'
    }
  }
  function onStorage(event: StorageEvent) {
    if ((event.key === profileKey || event.key === null) && event.newValue !== last)
      storageError.value = conflict
  }
  if (last === null && !unreadable) persist()
  watch(
    workspace,
    () => {
      unsaved.value = true
      persist()
    },
    { deep: true },
  )
  function findName(name: string) {
    return profiles.value.find((p) => p.policy.name.trim() === name.trim())
  }
  function availableName(base: string) {
    if (!findName(base)) return base
    for (let i = 2; ; i++) {
      const suffix = ' (' + i + ')'
      const next =
        Array.from(base)
          .slice(0, 64 - suffix.length)
          .join('') + suffix
      if (!findName(next)) return next
    }
  }
  function select(id: string) {
    if (profiles.value.some((p) => p.id === id)) workspace.value.active = id
  }
  function add(policy: Policy) {
    if (findName(policy.name) || validate(policy).length) return false
    const p = entry(policy)
    profiles.value.unshift(p)
    select(p.id)
    return true
  }
  function removeProfile(id: string) {
    const pos = profiles.value.findIndex((p) => p.id === id)
    if (pos < 0) return
    const remaining = profiles.value.filter((p) => p.id !== id)
    if (!remaining.length) remaining.push(entry(emptyPolicy()))
    workspace.value = {
      version: 1,
      profiles: remaining,
      active: activeId.value === id ? remaining[0].id : activeId.value,
    }
  }
  return {
    profiles,
    state,
    activeId,
    unsaved,
    storageError,
    retryable,
    select,
    add,
    removeProfile,
    findName,
    availableName,
    persist,
    onStorage,
  }
}
