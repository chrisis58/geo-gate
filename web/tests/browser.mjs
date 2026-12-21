import { chromium } from 'playwright-core'
import { pathToFileURL } from 'node:url'
import path from 'node:path'
import fs from 'node:fs'
import assert from 'node:assert/strict'
const launch = async () => {
  const b = await chromium.launch({
    ...(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' }),
    headless: true,
    args: ['--disable-background-networking', '--no-first-run'],
  })
  const page = await b.newPage({ viewport: { width: 1440, height: 900 }, locale: 'zh-CN' })
  page.setDefaultTimeout(4000)
  page.on('pageerror', (e) => {
    console.error(e)
    process.exitCode = 1
  })
  page.on('console', (msg) => {
    if (['warning', 'error'].includes(msg.type())) console.error(msg.text().slice(0, 250))
  })
  const external = []
  page.on('request', (r) => {
    if (!r.url().startsWith('file:') && !r.url().startsWith('blob:')) external.push(r.url())
  })
  try {
    await page.goto(pathToFileURL(path.resolve(process.argv[2] || 'dist/index.html')).href)
    const btn = (name, loc = page) => loc.getByRole('button', { name, exact: true })
    const click = async (name, loc = page) => await btn(name, loc).click()
    const dialog = page.locator('dialog')
    await page.locator('h1').waitFor()
    const view = async () => {
      await click('JSON 预览')
      const obj = JSON.parse(await page.getByLabel('JSON 内容').inputValue())
      await click('关闭', dialog.locator('footer'))
      return obj
    }
    const readJSON = async (text) => {
      await page
        .locator('[type=file]')
        .setInputFiles({ name: 'test.json', mimeType: 'application/json', buffer: Buffer.from(text) })
    }
    const original = await view()
    assert.equal(original.rules.length, 5)
    await click('新建策略')
    await dialog.locator('input').fill('研发中心')
    await click('确认新建')
    await click('添加规则')
    await dialog.getByPlaceholder('例如：管理后台').fill('杭州应用')
    await dialog.locator('select').first().selectOption('both')
    await dialog.getByPlaceholder('80, 443, 9000-9010').fill('8080， 8200-8300')
    await dialog.getByLabel('搜索省市').fill('hangzhou')
    await dialog.getByLabel('杭州市', { exact: true }).check()
    await dialog.getByLabel('搜索省市').fill('上海')
    await dialog.getByLabel('上海市', { exact: true }).check()
    await click('保存规则')
    await click('复制')
    await dialog.getByLabel('启用规则').check()
    await click('保存规则')
    assert.match(await dialog.getByRole('alert').innerText(), /重叠/)
    await click('取消')
    await click('全局白名单')
    await click('添加地址')
    await dialog.locator('input').first().fill('192.0.2.3/24')
    await click('保存地址')
    assert.match(await dialog.getByRole('alert').innerText(), /CIDR/)
    await dialog.locator('input').first().fill('192.0.2.0/24')
    await click('保存地址')
    await click('更新设置')
    await page.locator('select').nth(1).selectOption('weekly')
    await page.locator('input[type=time]').fill('14:15')
    await click('配置校验')
    await click('导出 JSON', dialog)
    const downloadPromise = page.waitForEvent('download')
    await click('下载 policy.json')
    const file = await downloadPromise
    assert.equal(file.suggestedFilename(), 'policy.json')
    const content = fs.readFileSync(await file.path(), 'utf8')
    const saved = JSON.parse(content)
    assert.equal(saved.rules.length, 1)
    assert.deepEqual(saved.rules[0].regions, [
      { province: '浙江省', cities: ['杭州市'] },
      { province: '上海市', all_cities: true },
    ])
    assert.deepEqual(saved.rules[0].ports, ['8080', '8200-8300'])
    assert.deepEqual(saved.rules[0].protocols, ['tcp', 'udp'])
    assert.equal(saved.whitelist[0].address, '192.0.2.0/24')
    assert.equal(saved.update.time, '14:15')
    await page.reload()
    assert.deepEqual(await view(), saved)
    await click('切换策略')
    await click('复制策略 研发中心')
    await dialog.locator('input').fill('测试环境')
    await click('确认复制')
    await page.getByRole('switch').click()
    assert.equal((await view()).rules[0].enabled, false)
    await click('切换策略')
    await click('编辑策略 测试环境')
    await dialog.locator('input').fill('预发布')
    await click('保存')
    await click('切换策略')
    await click('切换到研发中心')
    assert.deepEqual(await view(), saved)
    await click('切换策略')
    await click('删除策略 预发布')
    await click('确认删除策略')
    await page.reload()
    assert.deepEqual(await view(), saved)
    await click('切换策略')
    assert.equal(await btn('切换到预发布').count(), 0)
    await click('切换到示例策略')
    await page.reload()
    assert.deepEqual(await view(), original)
    await click('切换策略')
    await click('切换到研发中心')
    console.log('Profile creation, copy, isolation, rename, deletion and reload OK')
    await click('导入 JSON')
    await readJSON('{')
    await dialog.getByRole('alert').waitFor()
    assert.equal(await btn('确认导入').isEnabled(), false)
    await click('取消')
    assert.deepEqual(await view(), saved)
    await click('使用指南')
    await click('重新载入示例')
    await click('确认载入')
    assert.deepEqual(await view(), original)
    await click('导入 JSON')
    await readJSON(content)
    await click('确认导入')
    assert.deepEqual(await view(), saved)
    const changed = { ...saved, enabled: false }
    await click('导入 JSON')
    await readJSON(JSON.stringify(changed))
    await click('确认导入')
    assert.deepEqual(await view(), { ...changed, name: '研发中心 (2)' })
    await click('切换策略')
    await click('切换到研发中心')
    assert.deepEqual(await view(), saved)
    await click('导入 JSON')
    await readJSON(JSON.stringify(changed))
    await dialog.getByLabel(/替换本地同名/).check()
    await click('确认导入')
    assert.deepEqual(await view(), changed)
    await click('启用策略')
    assert.deepEqual(await view(), saved)
    await click('编辑')
    await dialog.getByPlaceholder('例如：管理后台').fill('运维入口')
    await click('保存规则')
    await page.getByRole('switch').click()
    await page.getByLabel('状态筛选').selectOption('on')
    assert.equal(await page.locator('tbody tr').count(), 0)
    await click('清除筛选')
    await click('删除')
    await click('确认删除')
    assert.equal((await view()).rules.length, 0)
    console.log('JSON roundtrip, region selection, IP and range checks, CRUD OK')
    for (const width of [1440, 1024, 768, 390, 360]) {
      await page.setViewportSize({ width, height: 844 })
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
        false,
        'overflow at ' + width,
      )
    }
    await click('添加规则')
    await dialog.getByPlaceholder('例如：管理后台').fill('移动端测试')
    await dialog.getByPlaceholder('80, 443, 9000-9010').fill('8081')
    await dialog.getByLabel('整个浙江省').check()
    await click('保存规则')
    await click('切换导航')
    await click('全局白名单')
    await page.getByRole('heading', { name: '全局白名单' }).waitFor()
    await click('切换策略')
    await click('切换到示例策略')
    await page.reload()
    assert.equal(await page.locator('tbody tr').count(), 5)
    assert.equal(await page.locator('.storage-alert').count(), 0)
    assert.deepEqual(external, [])
    console.log('PASS; no external requests')
  } finally {
    await b.close()
  }
}
launch().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
