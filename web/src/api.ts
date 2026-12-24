export interface UserInfo {
  id: number
  username: string
  totp_enabled?: boolean
}

export interface PublicAuthProviders {
  password_enabled: boolean
  oidc_enabled: boolean
  provider_name: string
  auto_redirect: boolean
  panel_name?: string
  panel_logo?: string
}

export interface OIDCAdminConfig {
  enabled: boolean
  provider_name: string
  issuer_url: string
  client_id: string
  has_client_secret: boolean
  scopes: string
  allowed_users: string
  allowed_groups: string
  redirect_url: string
  auto_redirect: boolean
  disable_password_login: boolean
  insecure_skip_verify: boolean
}

export interface OIDCDiscoveryTestResult {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  userinfo_endpoint: string
  jwks_uri: string
  signing_keys_count: number
}

export interface PendingStateView {
  active: boolean
  pending_id?: string
  expires_at?: string
  remaining_sec?: number
  access_url?: string
}

export interface MeResponse {
  user: UserInfo
  csrf_token: string
  reverified: boolean
  node_role: string
  version: string
  panel_name?: string
  panel_logo?: string
  pending: PendingStateView
}

export interface OverviewResponse {
  node_id: string
  hostname: string
  display_name?: string
  os: string
  kernel: string
  arch: string
  init_system: string
  uptime_sec: number
  cpu_cores: number
  cpu_percent: number
  load1: number
  load5: number
  load15: number
  mem_total: number
  mem_used: number
  mem_percent: number
  swap_total?: number
  swap_used?: number
  swap_percent?: number
  disk_total: number
  disk_used: number
  disk_percent: number
  net_rx_bps: number
  net_tx_bps: number
  panel: {
    version: string
    role: string
    safe_mode: boolean
    tls_mode: string
    core_pid: number
    gateway_pid: number
    core_heap_kb: number
    core_sys_kb: number
    uptime_sec: number
  }
}

export interface AuditEntry {
  id: number
  actor: string
  ip: string
  action: string
  target: string
  result: string
  detail: string
  created_at: string
}

export interface TerminalSnippetItem {
  id: string
  title: string
  category: string
  command: string
  description?: string
  auto_enter: boolean
}

export interface TerminalSnippetsResponse {
  items: TerminalSnippetItem[]
  customized: boolean
}

export interface AuditListResponse {
  items: AuditEntry[]
  total: number
  page: number
  size: number
}

export interface SessionItem {
  id: string
  ip: string
  user_agent: string
  created_at: string
  last_seen_at: string
  expires_at: string
  current: boolean
}

export interface APIKeyItem {
  id: number
  name: string
  scopes: string
  user_id: number
  expires_at?: string
  created_at: string
  last_used_at?: string
}

export interface PanelSettings {
  panel_name?: string
  panel_logo?: string
  listen: string
  port: number
  entry: string
  safe_mode: boolean
  tls_mode: string
  domain: string
  ip_whitelist: string
  session_bind_ip: boolean
  trust_loopback_proxy: boolean
  repo_policy: string
  access_url: string
  pending: PendingStateView
}

export interface MetricPoint {
  ts: number
  cpu_percent: number
  load1: number
  mem_used: number
  mem_total: number
  mem_percent: number
  disk_used: number
  disk_total: number
  disk_percent: number
  net_rx_bps: number
  net_tx_bps: number
}

export interface FileEntry {
  name: string
  path: string
  is_dir: boolean
  is_symlink: boolean
  size: number
  mode_octal: string
  mode_str: string
  owner: string
  group: string
  mod_time: string
}

export interface ProcessItem {
  pid: number
  ppid: number
  name: string
  username: string
  status: string
  cpu_percent: number
  mem_rss: number
  mem_percent: number
  cmdline: string
  listen_ports: number[]
}

export interface PortItem {
  proto: string
  local_ip: string
  port: number
  status: string
  pid: number
  process_name: string
}

export interface ServiceStatusItem {
  origin?: 'user' | 'system' | 'unknown'
  name: string
  running: boolean
  enabled: boolean
  summary: string
}

export interface CronJobItem {
  id: number
  name: string
  schedule: string
  command: string
  run_user: string
  timeout_sec: number
  enabled: boolean
  last_status: string
  last_run_at?: string
  created_at: string
  updated_at: string
}

export interface CronRunItem {
  id: number
  job_id: number
  started_at: string
  finished_at?: string
  duration_ms: number
  exit_code: number
  status: string
  output: string
}

export interface FirewallRuleItem {
  id: number
  rule_type: 'port' | 'ip'
  action: 'allow' | 'drop'
  proto: 'tcp' | 'udp' | 'tcp+udp'
  port_range: string
  source_ip: string
  remark: string
  created_at: string
}

export interface FirewallCandidateItem {
  id: 'ufw' | 'firewalld' | 'nftables' | 'iptables'
  name: string
  package: string
  description: string
  recommended: boolean
  supported: boolean
  installed: boolean
  active: boolean
}

export interface FirewallStateResponse {
  backend: string
  input_policy?: string
  sync_warning?: string
  os: string
  distro_family: string
  node_role: string
  panel_port: number
  ssh_ports: number[]
  candidates: FirewallCandidateItem[]
  rules: FirewallRuleItem[]
}

export interface FirewallRawResponse {
  backend: string
  input_policy: string
  raw: string
}

export interface PluginSummaryResponse {
  websites_ready: boolean
  nginx_installed: boolean
  caddy_installed: boolean
  php_installed: boolean
  php_installed_versions: string[]
  database_installed: boolean
  installed_apps: string[]
  docker_installed: boolean
  fail2ban_installed: boolean
  ftp_installed?: boolean
  ecs_installed?: boolean
  netopt_installed?: boolean
}

export interface FTPServerConfig {
  port: number
  pasv_min_port: number
  pasv_max_port: number
  pasv_address: string
  tls_enabled: boolean
  require_tls: boolean
}

export interface FTPUserItem {
  id: number
  username: string
  root_dir: string
  writable: boolean
  enabled: boolean
  remark: string
  created_at: string
  updated_at: string
}

export interface FTPStatusResponse {
  installed: boolean
  running: boolean
  version: string
  config_path: string
  config: FTPServerConfig
  users: FTPUserItem[]
}

export interface ECSRunOptions {
  preset: 'quick' | 'full' | 'network' | 'hardware' | 'custom' | 'import'
  basic: boolean
  cpu: boolean
  cpu_method: 'sysbench' | 'geekbench'
  cpu_thread: 'multi' | 'single'
  memory: boolean
  memory_method: 'stream' | 'sysbench' | 'dd'
  disk: boolean
  disk_method: 'fio' | 'dd'
  disk_path?: string
  ut: boolean
  ip_version: 'auto' | 'ipv4' | 'ipv6'
  security: boolean
  email: boolean
  backtrace: boolean
  nt3: boolean
  nt3_location: 'GZ' | 'SH' | 'BJ' | 'CD' | 'ALL'
  nt3_type: 'ipv4' | 'ipv6' | 'both'
  speed: boolean
  sp_num: number
  ping: boolean
  upload: boolean
}

export interface ECSReportSection {
  id: string
  category: string
  title: string
  content: string
}

export interface ECSDimensionScore {
  key: string
  label: string
  score: number
  tier: string
  summary: string
}

export interface ECSHardwareInsight {
  cpu_model: string
  cpu_cores: string
  cpu_freq: string
  cpu_cache: string
  aes_ni: string
  vmx: string
  virtualization: string
  memory: string
  swap: string
  disk: string
  os: string
  kernel: string
  tcp_cc: string
  nat_type: string
  asn: string
  location: string
  single_score: number
  multi_score: number
  bench_method: string
  mem_read_mbs: number
  mem_write_mbs: number
  cpu_tier: string
  verdict: string
}

export interface ECSDiskBlockMetric {
  block_size: string
  read_mbs: number
  write_mbs: number
  total_mbs: number
  total_iops: number
  raw_line: string
}

export interface ECSStorageInsight {
  tested: boolean
  disk_tier: string
  rand_4k_mbs: number
  rand_4k_iops: number
  seq_peak_mbs: number
  dd_summary?: string
  metrics: ECSDiskBlockMetric[]
  verdict: string
}

export interface ECSUnlockServiceItem {
  name: string
  status: 'unlocked' | 'partial' | 'blocked' | 'unknown'
  native: boolean
  region: string
  detail: string
}

export interface ECSUnlockInsight {
  tested: boolean
  unlocked_count: number
  partial_count: number
  blocked_count: number
  items: ECSUnlockServiceItem[]
  verdict: string
}

export interface ECSSecurityInsight {
  tested: boolean
  ip_type: string
  fraud_score?: number
  abuse_score?: number
  bot_traffic_pct?: number
  risk_level: string
  blacklist_clean?: boolean
  google_ok?: boolean
  port25_open?: boolean
  port25_summary: string
  findings?: string[]
  verdict: string
}

export interface ECSCarrierRouteItem {
  carrier: string
  line: string
  tier: 'premium' | 'standard' | 'detour'
  detail: string
}

export interface ECSSpeedNodeItem {
  node: string
  upload: string
  download: string
  latency: string
  up_mbps: number
  down_mbps: number
  latency_ms: number
}

export interface ECSPingNodeItem {
  name: string
  carrier: '中国电信' | '中国联通' | '中国移动' | '其他' | string
  province: string
  region: string
  latency_ms: number
  timeout: boolean
}

export interface ECSNetworkInsight {
  tested: boolean
  route_tier: string
  upstream_transit?: string
  china_latency_ms?: number
  china_ping_avg_ms?: number
  china_up_peak_mbps?: number
  china_ping_loss_pct?: number
  carriers?: ECSCarrierRouteItem[]
  peak_up_mbps: number
  peak_down_mbps: number
  best_latency_ms: number
  speed_nodes?: ECSSpeedNodeItem[]
  ping_nodes?: ECSPingNodeItem[]
  verdict: string
}

export interface ECSReportAnalysis {
  overall_score: number
  grade: 'S' | 'A' | 'B' | 'C' | string
  headline: string
  elapsed_sec?: number
  share_url: string
  suitable_scenarios: string[]
  highlights: string[]
  warnings?: string[]
  recommendations: string[]
  dimensions: ECSDimensionScore[]
  hardware: ECSHardwareInsight
  storage: ECSStorageInsight
  unlock: ECSUnlockInsight
  security: ECSSecurityInsight
  network: ECSNetworkInsight
  sections: ECSReportSection[]
}

export interface ECSReportBrief {
  id: number
  preset: string
  options_json: string
  duration_sec: number
  overall_score: number
  grade: string
  headline: string
  share_url: string
  created_at: string
}

export interface ECSFullReport extends ECSReportBrief {
  options: ECSRunOptions
  analysis: ECSReportAnalysis
  raw_output: string
}

export interface ECSStatusResponse {
  installed: boolean
  version: string
  bin_path: string
  arch_target: string
  supported: boolean
  running: boolean
  active_task_id: string
  reports: ECSReportBrief[]
  latest_report?: ECSFullReport | null
}

export interface NetOptApplyOptions {
  profile: 'bbr_standard' | 'cross_border' | 'high_concurrency' | 'custom' | string
  congestion_control: string
  qdisc: string
  max_buffer_mb: number
  fastopen: number
  enable_conntrack: boolean
  enable_limits: boolean
  custom_overrides?: Record<string, string>
}

export interface NetOptSysctlItem {
  key: string
  group: string
  label: string
  description: string
  current_val: string
  target_val: string
  baseline_val?: string
  supported: boolean
  in_sync: boolean
}

export interface NetOptApplyItemResult {
  key: string
  value: string
  status: 'applied' | 'skipped'
  message?: string
}

export interface NetOptSockStat {
  available: boolean
  tcp_inuse: number
  tcp_orphan: number
  tcp_tw: number
  tcp_alloc: number
  tcp_mem_mb: number
}

export interface NetOptStatusResponse {
  installed: boolean
  supported: boolean
  os: string
  kernel_version: string
  kernel_bbr_ready: boolean
  virtualization: string
  mem_total_bytes: number
  mem_tier: 'low' | 'medium' | 'high' | string
  auto_buffer_mb: number
  available_cc: string[]
  available_qdiscs: string[]
  current_cc: string
  current_qdisc: string
  bbr_active: boolean
  config_persisted: boolean
  config_path: string
  active_profile: string
  has_baseline: boolean
  options: NetOptApplyOptions
  items: NetOptSysctlItem[]
  sockstat: NetOptSockStat
}

export interface Fail2banJailConfig {
  ignore_ip: string
  bantime_sec: number
  findtime_sec: number
  maxretry: number
  sshd_enabled: boolean
  sshd_port: string
  nginx_auth_enabled: boolean
  nginx_botsearch_enabled: boolean
  whitelist_current_ip?: boolean
}

export interface Fail2banJailStatus {
  name: string
  currently_failed: number
  total_failed: number
  currently_banned: number
  total_banned: number
  banned_ips: string[]
}

export interface Fail2banBannedIP {
  jail: string
  ip: string
}

export interface Fail2banStatusResponse {
  installed: boolean
  running: boolean
  version: string
  ban_action: string
  config_path: string
  config: Fail2banJailConfig
  jails: Fail2banJailStatus[]
  banned_ips: Fail2banBannedIP[]
}

export interface SELinuxStatus {
  applicable: boolean
  family: string
  mode: string
  enforcing: boolean
  booleans: Record<string, boolean>
}

export interface RepoCatalogItem {
  id: string
  name: string
  family: string
  maintainer: string
  purpose: string
  trust: 'L1' | 'L2' | 'L3'
  gpg_url: string
  gpg_fingerprint: string
  applicable: boolean
  consented: boolean
  consented_by?: string
  blocked_by_distro_only: boolean
}

export interface WebEngineVersionOption {
  value: string
  label: string
  description: string
  source: 'vendor' | 'module' | 'github-release' | 'distro'
  recommended: boolean
  supported: boolean
  reason?: string
}

export interface WebEngineStatus {
  id: 'nginx' | 'caddy'
  name: string
  installed: boolean
  version: string
  running: boolean
  version_options?: WebEngineVersionOption[]
}

export interface ExternalNginxServerBlock {
  index: number
  domains: string[]
  listen_ports: string[]
  site_type: 'proxy' | 'php' | 'static'
  root_dir: string
  index_files: string
  proxy_upstream: string
  fastcgi_pass: string
  ssl_cert_path: string
  ssl_key_path: string
  force_https: boolean
  is_https_redirect_only: boolean
  raw_block: string
}

export interface ExternalNginxCandidateItem {
  name: string
  domains: string[]
  site_type: 'proxy' | 'php' | 'static'
  root_dir: string
  index_files: string
  proxy_upstream: string
  ssl_cert_path: string
  ssl_key_path: string
  force_https: boolean
  raw_config: string
  conflict_domains?: string[]
}

export interface ExternalNginxFileItem {
  engine?: 'nginx' | 'caddy'
  format?: string
  path: string
  real_path: string
  is_symlink: boolean
  is_main_config: boolean
  size: number
  mod_time: string
  servers: ExternalNginxServerBlock[]
  candidates: ExternalNginxCandidateItem[]
  adoptable: boolean
  adopt_note?: string
}

export interface ExternalNginxListResponse {
  items: ExternalNginxFileItem[]
  adoptable_count: number
}

export interface SiteItem {
  id: number
  name: string
  domains: string[]
  site_type: 'static' | 'proxy' | 'php' | 'java' | 'python'
  root_dir: string
  proxy_upstream: string
  php_version: string
  site_user: string
  writable_dirs: string[]
  fpm_max_children: number
  app_port: number
  app_runtime: string
  python_runtime: string
  app_entry: string
  app_args: string
  app_env: string
  cert_id: number
  force_https: boolean
  http2_enabled: boolean
  gzip_enabled: boolean
  index_files: string
  custom_config: string
  raw_web_config?: string
  raw_service_unit?: string
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface SiteConfigPreviewResponse {
  engine: string
  content: string
  generated_content: string
  custom_config: string
  raw_web_config: string
  web_override_active: boolean
  service_unit?: string
  generated_service_unit?: string
  raw_service_unit?: string
  service_override_active?: boolean
  updated?: boolean
}

export interface RuntimeInventoryItem {
  id: string
  lang: 'java' | 'python'
  label: string
  version: string
  binary: string
  home_dir?: string
  source: 'system' | 'adoptium' | 'tarball' | 'pkg' | 'custom'
  managed: boolean
  removable: boolean
  installed: boolean
  site_count: number
  package_name?: string
}

export interface AvailableOSPackageOption {
  lang: 'java' | 'python'
  version: string
  label: string
  packages: string[]
  repo_version?: string
}

export interface SiteRuntimesResponse {
  java_runtimes: RuntimeInventoryItem[]
  python_runtimes: RuntimeInventoryItem[]
  os_java_packages: AvailableOSPackageOption[]
  os_python_packages: AvailableOSPackageOption[]
  python_modes: Array<{ value: string; label: string }>
}

export interface AdoptiumReleaseCatalog {
  online: boolean
  releases: number[]
  lts_releases: number[]
  most_recent_lts: number
  error_message?: string
}

export interface CertSyncTargetItem {
  cert_id: number
  node_id: string
  auto_sync: boolean
  remote_cert_id: number
  last_status: '' | 'success' | 'failed'
  last_error: string
  last_synced_at: string
  updated_at: string
}

export interface CertSyncResultItem {
  node_id: string
  status: 'success' | 'failed'
  remote_cert_id?: number
  reloaded: boolean
  error?: string
}

export interface CertItem {
  id: number
  name: string
  domains: string[]
  source: 'acme' | 'custom' | 'self-signed' | 'synced'
  challenge_type: string
  dns_account_id: number
  acme_email: string
  issuer: string
  not_before: string
  not_after: string
  days_left: number
  auto_renew: boolean
  last_renew_status: string
  last_renew_error: string
  sync_source_key?: string
  sync_targets?: CertSyncTargetItem[]
}

export interface DNSAccountItem {
  id: number
  name: string
  provider: string
  created_at: string
}

export interface TaskRecordItem {
  id: string
  type: string
  status: 'pending' | 'running' | 'success' | 'failed' | 'interrupted'
  progress: number
  error_msg: string
  created_at: string
  updated_at: string
}

export interface PHPVersionItem {
  version: string
  display_name: string
  base_packages: string[]
  fpm_service: string
  pool_dir: string
  ini_dropin: string
  required_repos: string[]
  supported: boolean
  unsupported_reason?: string
  installed: boolean
  running: boolean
  site_count: number
  extensions: string[]
  ini_overrides: Record<string, string>
}

export interface PHPVersionListResponse {
  family: string
  alpine_notice: boolean
  repo_policy: string
  standard_extensions: string[]
  items: PHPVersionItem[]
}

export interface SiteUserItem {
  username: string
  uid: number
  gid: number
  managed_by_panel: boolean
  created_at: string
}

export interface PermissionReportItem {
  root_dir: string
  site_user: string
  total_scanned: number
  mismatched_mode: number
  mismatched_owner: number
  root_owned_files: number
  fixed_count: number
}

export interface BackupArchiveItem {
  name: string
  path: string
  size: number
  encrypted: boolean
  mod_time: string
}

export interface BackupListResponse {
  rclone_installed?: boolean
  remote_targets?: string[]
  items: BackupArchiveItem[]
  auto_enabled: boolean
  auto_schedule: string
  keep_count: number
}

export interface UpgradeStatusInfo {
  status: 'running' | 'success' | 'failed' | 'rolled_back'
  target_version: string
  previous_version: string
  message: string
  updated_at: string
}

export interface UpdateStatusResponse {
  current_version: string
  channel: 'stable' | 'beta'
  manifest_url: string
  rollback_ready: boolean
  rollback_version?: string
  last_upgrade_status?: UpgradeStatusInfo | null
}

export interface UpdateCheckResponse {
  channel: 'stable' | 'beta'
  current_version: string
  latest_version: string
  has_update: boolean
  published_at: string
  notes: string
  platform_key: string
  asset: {
    url: string
    sha256: string
    minisig: string
  }
  rollback_ready: boolean
  rollback_version?: string
}

export interface RecipeParamOption {
  value: string
  label: string
}

export interface RecipeParamItem {
  key: string
  label: string
  default: string
  options?: RecipeParamOption[]
  immutable?: boolean
  generate?: string
  secret?: boolean
  description?: string
}

export interface AppCatalogItem {
  id: string
  name: string
  version: string
  category: string
  description: string
  supported: boolean
  unsupported_reason?: string
  params: RecipeParamItem[]
  keep_data_by_default: boolean
  installed: boolean
  running: boolean
  service_name: string
  config_path: string
  current_params: Record<string, string>
}

export interface DBEngineOverviewItem {
  id: string
  name: string
  version?: string
  installed: boolean
  running: boolean
  bind: string
  port: string
  params: Record<string, string>
}

export interface DatabaseItem {
  id: number
  engine: 'mariadb' | 'mysql' | 'postgresql'
  name: string
  charset: string
  owner_user: string
  remark: string
  created_at: string
}

export interface DatabaseUserItem {
  id: number
  engine: 'mariadb' | 'mysql' | 'postgresql'
  username: string
  host: string
  databases: string[]
  privileges: string
  created_at: string
  updated_at: string
}

export interface SQLBackupItem {
  name: string
  size: number
  mod_time: string
}

export interface DockerEngineInfo {
  server_version: string
  api_version: string
  os: string
  arch: string
  storage_driver: string
  cgroup_driver: string
  docker_root_dir: string
  containers_total: number
  containers_running: number
  containers_paused: number
  containers_stopped: number
  images_total: number
}

export interface DockerDaemonConfig {
  registry_mirrors: string[]
  live_restore: boolean
  log_max_size: string
  log_max_file: string
  ipv6: boolean
  config_path: string
}

export interface DockerStatusResponse {
  installed: boolean
  running: boolean
  socket_path: string
  compose_available: boolean
  compose_version: string
  engine: DockerEngineInfo | null
  daemon_config: DockerDaemonConfig
  install_sources: Array<{ value: string; label: string; recommended: boolean }>
  repo_policy: string
}

export interface DockerContainerItem {
  id: string
  short_id: string
  name: string
  image: string
  command: string
  state: string
  status: string
  created: number
  ports: string[]
  mounts: string[]
  network_mode: string
  compose_project?: string
  compose_service?: string
  compose_working_dir?: string
  compose_config_files?: string
}

export interface DockerContainerStats {
  cpu_percent: number
  mem_used: number
  mem_limit: number
  mem_percent: number
  net_rx_bytes: number
  net_tx_bytes: number
}

export interface DockerComposeProjectItem {
  id: number
  name: string
  dir_path: string
  compose_file?: string
  compose_yml: string
  env_content: string
  remark: string
  auto_start: boolean
  is_external?: boolean
  file_exists?: boolean
  running_count: number
  total_count: number
  services: string[]
  created_at: string
  updated_at: string
}

export interface DockerDiscoveredComposeItem {
  name: string
  dir_path: string
  compose_file: string
  services: string[]
  running_count: number
  total_count: number
  file_readable: boolean
  has_env: boolean
  source: 'container' | 'filesystem'
}

export interface DockerImageItem {
  id: string
  short_id: string
  tags: string[]
  size: number
  created: number
  containers: number
}

export interface DockerNetworkItem {
  id: string
  short_id: string
  name: string
  driver: string
  scope: string
  subnet: string
  gateway: string
  built_in: boolean
}

export interface DockerVolumeItem {
  name: string
  driver: string
  mountpoint: string
  created_at: string
  labels?: Record<string, string>
}

export interface NodeResourceOverride {
  enabled: boolean
  cpu_enabled: boolean
  cpu_threshold: number
  cpu_sustain_minutes: number
  mem_enabled: boolean
  mem_threshold: number
  mem_sustain_minutes: number
  disk_enabled: boolean
  disk_threshold: number
  net_unit?: 'mbps' | 'mbs'
  net_tx_enabled?: boolean
  net_tx_threshold?: number
  net_tx_sustain_minutes?: number
  net_rx_enabled?: boolean
  net_rx_threshold?: number
  net_rx_sustain_minutes?: number
}

export interface ClusterNodeItem {
  id: string
  name: string
  role: 'standalone' | 'master' | 'agent'
  online: boolean
  hostname: string
  os: string
  arch: string
  version: string
  protocol_version: number
  address: string
  last_seen_at?: string
  metrics_ready?: boolean
  cpu_cores?: number
  cpu_percent?: number
  mem_total?: number
  mem_used?: number
  mem_percent?: number
  disk_total?: number
  disk_used?: number
  disk_percent?: number
  load1?: number
  net_rx_bps?: number
  net_tx_bps?: number
  uptime_sec?: number
  has_alert_override?: boolean
  alert_override?: NodeResourceOverride
}

export interface JoinTokenResponse {
  token: string
  expires_at: string
  master_url: string
  install_script_url?: string
  install_join_command?: string
  join_command: string
}

export class ApiError extends Error {
  code: string
  status: number
  detail: Record<string, any>
  constructor(message: string, code: string, status: number, detail: Record<string, any> = {}) {
    super(message)
    this.code = code
    this.status = status
    this.detail = detail
  }
}

let csrfToken = ''
let activeNodeId = 'local'
let reverifyPrompter: (() => Promise<boolean>) | null = null

export function setCSRFToken(token: string) {
  csrfToken = token
}

export function getActiveNodeId(): string {
  return activeNodeId
}

export function setActiveNodeId(nodeId: string) {
  activeNodeId = nodeId || 'local'
}

function rewriteForActiveNode(subPath: string): string {
  if (!activeNodeId || activeNodeId === 'local') {
    return subPath
  }
  const enc = encodeURIComponent(activeNodeId)
  if (subPath.startsWith('/nodes/local/')) {
    return `/nodes/${enc}/` + subPath.slice('/nodes/local/'.length)
  }
  if (subPath === '/nodes/local') {
    return `/nodes/${enc}`
  }
  if (subPath.startsWith('/tasks/')) {
    return `/nodes/${enc}/tasks/` + subPath.slice('/tasks/'.length)
  }
  if (subPath === '/tasks') {
    return `/nodes/${enc}/tasks`
  }
  return subPath
}

export function registerReverifyPrompter(fn: (() => Promise<boolean>) | null) {
  reverifyPrompter = fn
}

export function getEntryBase(): string {
  const injected = window.__ZP_ENTRY__
  if (injected) {
    return injected.replace(/\/+$/, '')
  }
  const seg = window.location.pathname.split('/').filter(Boolean)[0]
  return seg ? `/${seg}` : ''
}

export function buildWSURL(apiSubPath: string): string {
  const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const resolved = rewriteForActiveNode(apiSubPath)
  return `${wsProto}//${window.location.host}${getEntryBase()}/api/v1${resolved}`
}

export function buildDownloadURL(nodeId: string, filePath: string): string {
  const effNode = nodeId === 'local' ? activeNodeId : nodeId
  return `${getEntryBase()}/api/v1/nodes/${encodeURIComponent(effNode)}/files/download?path=${encodeURIComponent(filePath)}`
}

export function buildBackupDownloadURL(name: string): string {
  return `${getEntryBase()}/api/v1/lifecycle/backups/${encodeURIComponent(name)}/download`
}

export async function uploadBackupArchive(file: File): Promise<void> {
  const sendOnce = async () => {
    const headers = new Headers({ 'Content-Type': 'application/octet-stream' })
    if (csrfToken) {
      headers.set('X-CSRF-Token', csrfToken)
    }
    return fetch(`${getEntryBase()}/api/v1/lifecycle/backups/upload?name=${encodeURIComponent(file.name)}`, {
      method: 'POST',
      headers,
      body: file,
      credentials: 'same-origin'
    })
  }

  let resp = await sendOnce()
  if (resp.status === 403 && reverifyPrompter) {
    const data = await resp.clone().json().catch(() => ({}))
    if (data?.error?.code === 'REVERIFY_REQUIRED') {
      const ok = await reverifyPrompter()
      if (ok) {
        resp = await sendOnce()
      }
    }
  }
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}))
    throw new Error(data?.error?.message || `上传备份失败 (HTTP ${resp.status})`)
  }
}

export async function uploadFileChunk(
  nodeId: string,
  dir: string,
  fileName: string,
  uploadId: string,
  index: number,
  total: number,
  chunk: Blob
): Promise<void> {
  const q = new URLSearchParams({
    dir,
    name: fileName,
    upload_id: uploadId,
    index: String(index),
    total: String(total)
  })
  const headers = new Headers({ 'Content-Type': 'application/octet-stream' })
  if (csrfToken) {
    headers.set('X-CSRF-Token', csrfToken)
  }
  const effNode = nodeId === 'local' ? activeNodeId : nodeId
  const resp = await fetch(`${getEntryBase()}/api/v1/nodes/${encodeURIComponent(effNode)}/files/upload/chunk?${q.toString()}`, {
    method: 'POST',
    headers,
    body: chunk,
    credentials: 'same-origin'
  })
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}))
    throw new Error(data?.error?.message || `上传分片失败 (HTTP ${resp.status})`)
  }
}

export interface NotifyChannelItem {
  id: number
  name: string
  type:
    | 'webhook'
    | 'feishu'
    | 'dingtalk'
    | 'wecom'
    | 'telegram'
    | 'wxpusher'
    | 'bark'
    | 'serverchan'
    | 'gotify'
    | 'smtp'
  enabled: boolean
  config: Record<string, string>
  has_secrets: boolean
  secret_hints: Record<string, string>
  events: string[]
  last_status: string
  last_error: string
  last_sent_at?: string
  created_at: string
  updated_at: string
}

export interface ChannelDeliveryLog {
  channel_id: number
  channel_name: string
  channel_type: string
  status: 'success' | 'failed'
  error?: string
}

export interface NotificationMessageItem {
  id: number
  category: string
  severity: 'info' | 'warning' | 'critical' | 'recovery'
  event_key: string
  node_id: string
  title: string
  body: string
  is_read: boolean
  deliveries: ChannelDeliveryLog[]
  created_at: string
}

export interface AlertPolicy {
  enabled: boolean
  cooldown_minutes: number
  notify_recovery: boolean
  cpu_enabled: boolean
  cpu_threshold: number
  cpu_sustain_minutes: number
  mem_enabled: boolean
  mem_threshold: number
  mem_sustain_minutes: number
  disk_enabled: boolean
  disk_threshold: number
  net_unit?: 'mbps' | 'mbs'
  net_tx_enabled?: boolean
  net_tx_threshold?: number
  net_tx_sustain_minutes?: number
  net_rx_enabled?: boolean
  net_rx_threshold?: number
  net_rx_sustain_minutes?: number
  node_overrides?: Record<string, NodeResourceOverride>
  cert_expiry_enabled: boolean
  cert_expiry_days: number
  cert_renew_fail_enabled: boolean
  cron_fail_enabled: boolean
  backup_fail_enabled: boolean
  backup_success_enabled: boolean
  login_lock_enabled: boolean
  login_success_enabled: boolean
  node_offline_enabled: boolean
  title_template?: string
  markdown_template?: string
  plain_template?: string
}

export async function apiRequest<T>(path: string, init: RequestInit = {}, allowReverifyRetry = true): Promise<T> {
  const resolvedPath = rewriteForActiveNode(path)
  const method = (init.method || 'GET').toUpperCase()
  const headers = new Headers(init.headers || {})
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  if (csrfToken && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    headers.set('X-CSRF-Token', csrfToken)
  }

  const resp = await fetch(`${getEntryBase()}/api/v1${resolvedPath}`, {
    ...init,
    method,
    headers,
    credentials: 'same-origin'
  })

  if (resp.status === 401 && resolvedPath !== '/auth/login' && resolvedPath !== '/auth/me') {
    window.dispatchEvent(new CustomEvent('zp:unauthorized'))
  }

  const data = await resp.json().catch(() => ({}))
  if (!resp.ok) {
    const code = data?.error?.code || 'HTTP_ERROR'
    const msg = data?.error?.message || `请求失败 (HTTP ${resp.status})`
    const detail = data?.error?.detail || {}

    // Automatically prompt step-up secondary verification and retry once if accepted (§5.2 Rule 5)
    if (allowReverifyRetry && resp.status === 403 && code === 'REVERIFY_REQUIRED' && reverifyPrompter) {
      const ok = await reverifyPrompter()
      if (ok) {
        return apiRequest<T>(path, init, false)
      }
    }
    throw new ApiError(msg, code, resp.status, detail)
  }
  return data as T
}
