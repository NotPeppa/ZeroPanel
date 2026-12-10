<script setup lang="ts">
import { ref } from 'vue'
import { NButton, NForm, NFormItem, NInput, NModal, NPopconfirm, NSelect, NSpace, NSwitch, useMessage } from 'naive-ui'
import { apiRequest } from '../api'
const props = defineProps<{ installed: boolean }>()
const emit = defineEmits<{changed: []}>()
const message = useMessage()
const show = ref(false), busy = ref(false), existing = ref(false)
const target = ref('s3')
const protocols = ['s3','webdav','ftps'].map(value => ({value,label:value.toUpperCase()}))
const blank = () => ({endpoint:'',directory:'',user:'',secret:'',region:'',explicit_tls:true})
const form = ref(blank())
const url = () => '/lifecycle/backups/remote/'+target.value+'/profile'
async function load(t:string) {
  target.value=t; busy.value=true; existing.value=false; form.value=blank()
  try {
    const {profile}=await apiRequest<{profile:ReturnType<typeof blank>|null}>(url())
    existing.value=!!profile
    if(profile) form.value={...profile,secret:''}
  } catch(e:any){message.error(e.message);show.value=false}
  finally {busy.value=false}
}
async function run(action:'install'|'save'|'remove') {
  busy.value=true
  try {
    if(action==='install') {
      await apiRequest('/lifecycle/backups/transport/install',{method:'POST'})
      message.success('已安装备份传输工具')
    } else {
      await apiRequest(url(),action==='save'?{method:'PUT',body:JSON.stringify(form.value)}:{method:'DELETE'})
      message.success(action==='save'?'远端目录可读取，配置已加密保存':'已移除面板配置，远端文件未删除')
      show.value=false
    }
    emit('changed')
  } catch(e:any){message.error(e.message)}
  finally {busy.value=false}
}
</script>
<template>
  <n-button size="small" @click="show=true;load(target)">配置远端存储</n-button>
  <n-modal v-model:show="show" preset="card" title="远端备份存储" style="max-width:560px" :closable="!busy" :mask-closable="!busy" :close-on-esc="!busy" @after-leave="form.secret=''">
    <n-space v-if="!props.installed" vertical>
      首次使用需要从当前系统软件源安装 rclone。
      <n-button :loading="busy" @click="run('install')">安装传输工具</n-button>
    </n-space>
    <n-form :disabled="busy" label-placement="top">
      <n-form-item label="协议"><n-select :value="target" :options="protocols" @update:value="load" /></n-form-item>
      <n-form-item :label="target==='ftps'?'主机和端口':'服务地址'"><n-input v-model:value="form.endpoint" :placeholder="target==='s3'?'AWS 可留空；兼容服务填 HTTPS 地址':target==='ftps'?'ftp.example.com:21':'https://example.com/dav/'" /></n-form-item>
      <n-form-item v-if="target==='ftps'" label="显式 TLS（关闭为隐式 TLS）"><n-switch v-model:value="form.explicit_tls" /></n-form-item>
      <n-form-item v-if="target==='s3'" label="区域"><n-input v-model:value="form.region" placeholder="例如 us-east-1" /></n-form-item>
      <n-form-item :label="target==='s3'?'Bucket / 目录':'远端目录'"><n-input v-model:value="form.directory" :placeholder="target==='s3'?'my-bucket/zeropanel':'相对路径，可留空'" /></n-form-item>
      <n-form-item :label="target==='s3'?'Access Key ID':'用户名'"><n-input v-model:value="form.user" /></n-form-item>
      <n-form-item :label="target==='s3'?'Secret Access Key':'密码'"><n-input v-model:value="form.secret" type="password" placeholder="保存时须输入；已保存的密钥不会回显" /></n-form-item>
    </n-form>
    <n-space justify="end">
      <n-popconfirm v-if="existing" @positive-click="run('remove')"><template #trigger><n-button :disabled="busy">移除配置</n-button></template>只移除面板保存的连接，不删除备份。</n-popconfirm>
      <n-button type="primary" :disabled="!props.installed || !form.secret" :loading="busy" @click="run('save')">测试并保存</n-button>
    </n-space>
  </n-modal>
</template>
