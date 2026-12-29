export type ContainerSourceType = 'PORTAINER' | 'KUBERNETES'
export type TlsVerificationStatus = 'UNKNOWN' | 'TRUSTED' | 'UNTRUSTED_CERT' | 'ERROR'
export type ContainerUpdateType = 'PATCH' | 'MINOR' | 'MAJOR' | 'DIGEST'
export type ContainerPinPolicy = 'ALL_STABLE' | 'MINOR_AND_PATCH' | 'PATCH_ONLY' | 'IGNORED'

export interface UntrustedCertSummary {
  sha256Fingerprint: string
  subjectDn: string
  issuerDn: string
  sans: string
  notBefore: string | null
  notAfter: string | null
}

export interface ContainerEnvironmentDto {
  id: string
  externalId: string
  name: string
  environmentType: string
  endpointUrl: string | null
  physicalDeviceId: string | null
  physicalDeviceName: string | null
  lastSeenAt: string
}

export interface ContainerSourceDto {
  id: string
  name: string
  sourceType: ContainerSourceType
  baseUrl: string
  hasSecret: boolean
  includeStopped: boolean
  cronSchedule: string
  nextRunAt: string | null
  enabled: boolean
  tlsStatus: TlsVerificationStatus
  untrustedCertificate: UntrustedCertSummary | null
  lastError: string | null
  lastCheckedAt: string | null
  createdAt: string
  updatedAt: string
  environments: ContainerEnvironmentDto[]
}

export interface ContainerUpdateDetailDto {
  id: string
  currentTag: string
  currentVersion: string | null
  currentDigest: string | null
  targetTag: string
  targetVersion: string | null
  targetDigest: string | null
  updateType: ContainerUpdateType
  repoUrl: string | null
  changelogUrl: string | null
  releaseNotesMarkdown: string | null
  checkedAt: string
}

export interface ContainerWorkloadDto {
  id: string
  sourceId: string | null
  sourceName: string | null
  environmentId: string | null
  environmentName: string | null
  environmentType: string | null
  physicalDeviceId: string | null
  physicalDeviceName: string | null
  externalId: string
  name: string
  namespace: string | null
  workloadKind: string
  imageReference: string
  imageRepository: string
  imageTag: string
  imageDigest: string | null
  currentVersion: string | null
  ociSourceUrl: string | null
  state: string
  pinPolicy: ContainerPinPolicy
  ignoredTargetVersion: string | null
  lastSeenAt: string
  availableUpdate: ContainerUpdateDetailDto | null
}

export interface TrustedTlsCertDto {
  id: string
  host: string
  port: number
  sha256Fingerprint: string
  subjectDn: string | null
  issuerDn: string | null
  sans: string | null
  notBefore: string | null
  notAfter: string | null
  trustedBy: string
  trustedAt: string
}

export interface RegistryCredentialDto {
  id: string
  registryHost: string
  username: string | null
  enabled: boolean
  createdAt: string
  updatedAt: string
}

export interface RepoOverrideDto {
  id: string
  imageRepository: string
  vcsProvider: 'GITHUB' | 'GITLAB'
  repoUrl: string
  updatedAt: string
}

export interface ScanSummaryDto {
  sourceId: string
  sourceName: string
  tlsStatus: TlsVerificationStatus
  environmentsDiscovered: number
  workloadsScanned: number
  updatesFound: number
  newlyNotifiedUpdates: number
  error: string | null
}

export interface PeerCertificateInfoDto {
  host: string
  port: number
  sha256Fingerprint: string
  subjectDn: string
  issuerDn: string
  sans: string
  notBefore: string | null
  notAfter: string | null
  pemCertificate: string
  trustedBySystemCa: boolean
  trustedByPin: boolean
}

export interface DiscoveredPortainerCandidateDto {
  physicalDeviceId: string
  deviceName: string
  ipAddress: string
  port: number
  suggestedUrl: string
  portainerVersion: string | null
  confirmedPortainer: boolean
  tlsStatus: TlsVerificationStatus
  untrustedCertificate: PeerCertificateInfoDto | null
  alreadyConfigured: boolean
}

export type ApiFetch = <T>(path: string, init?: RequestInit) => Promise<T>

export async function discoverPortainerNodes(
  apiClient: ApiFetch
): Promise<DiscoveredPortainerCandidateDto[]> {
  return apiClient<DiscoveredPortainerCandidateDto[]>('/api/containers/sources/discovered')
}

export async function inspectTlsCertificate(
  apiClient: ApiFetch,
  url: string
): Promise<PeerCertificateInfoDto> {
  return apiClient<PeerCertificateInfoDto>('/api/tls/trusted-certs/inspect', {
    method: 'POST',
    body: JSON.stringify({ url }),
  })
}

export async function trustTlsCertificate(
  apiClient: ApiFetch,
  url: string,
  expectedSha256Fingerprint: string
): Promise<TrustedTlsCertDto> {
  return apiClient<TrustedTlsCertDto>('/api/tls/trusted-certs', {
    method: 'POST',
    body: JSON.stringify({ url, expectedSha256Fingerprint }),
  })
}

export async function listContainerSources(apiClient: ApiFetch): Promise<ContainerSourceDto[]> {
  return apiClient<ContainerSourceDto[]>('/api/containers/sources')
}

export async function createContainerSource(
  apiClient: ApiFetch,
  payload: {
    name: string
    sourceType: ContainerSourceType
    baseUrl: string
    apiKey?: string
    includeStopped?: boolean
    cronSchedule?: string
  }
): Promise<ContainerSourceDto> {
  return apiClient<ContainerSourceDto>('/api/containers/sources', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export async function updateContainerSource(
  apiClient: ApiFetch,
  id: string,
  payload: {
    name?: string
    baseUrl?: string
    apiKey?: string
    includeStopped?: boolean
    cronSchedule?: string
    enabled?: boolean
  }
): Promise<ContainerSourceDto> {
  return apiClient<ContainerSourceDto>(`/api/containers/sources/${id}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  })
}

export async function deleteContainerSource(apiClient: ApiFetch, id: string): Promise<void> {
  await apiClient<void>(`/api/containers/sources/${id}`, { method: 'DELETE' })
}

export async function testContainerSource(
  apiClient: ApiFetch,
  id: string
): Promise<{ ok: boolean; tlsStatus: TlsVerificationStatus; message: string }> {
  return apiClient(`/api/containers/sources/${id}/test`, { method: 'POST' })
}

export async function trustContainerSourceTls(
  apiClient: ApiFetch,
  id: string,
  expectedSha256Fingerprint: string
): Promise<ContainerSourceDto> {
  return apiClient<ContainerSourceDto>(`/api/containers/sources/${id}/trust-tls`, {
    method: 'POST',
    body: JSON.stringify({ expectedSha256Fingerprint }),
  })
}

export async function linkEnvironmentDevice(
  apiClient: ApiFetch,
  sourceId: string,
  envId: string,
  physicalDeviceId: string | null
): Promise<ContainerEnvironmentDto> {
  return apiClient<ContainerEnvironmentDto>(
    `/api/containers/sources/${sourceId}/environments/${envId}/device`,
    {
      method: 'PUT',
      body: JSON.stringify({ physicalDeviceId }),
    }
  )
}

export async function triggerSourceScan(
  apiClient: ApiFetch,
  sourceId: string
): Promise<ScanSummaryDto> {
  return apiClient<ScanSummaryDto>(`/api/containers/sources/${sourceId}/scan`, { method: 'POST' })
}

export async function listContainerWorkloads(
  apiClient: ApiFetch,
  params?: {
    sourceId?: string
    deviceId?: string
    updatesOnly?: boolean
    updateType?: ContainerUpdateType
  }
): Promise<ContainerWorkloadDto[]> {
  const qs = new URLSearchParams()
  if (params?.sourceId) qs.set('sourceId', params.sourceId)
  if (params?.deviceId) qs.set('deviceId', params.deviceId)
  if (params?.updatesOnly) qs.set('updatesOnly', 'true')
  if (params?.updateType) qs.set('updateType', params.updateType)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return apiClient<ContainerWorkloadDto[]>(`/api/containers/workloads${suffix}`)
}

export async function listDeviceContainers(
  apiClient: ApiFetch,
  deviceId: string
): Promise<ContainerWorkloadDto[]> {
  return apiClient<ContainerWorkloadDto[]>(`/api/containers/devices/${deviceId}`)
}

export async function updateWorkloadPolicy(
  apiClient: ApiFetch,
  workloadId: string,
  payload: { pinPolicy?: ContainerPinPolicy; ignoredTargetVersion?: string }
): Promise<ContainerWorkloadDto> {
  return apiClient<ContainerWorkloadDto>(`/api/containers/workloads/${workloadId}/policy`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  })
}

export async function listTrustedTlsCerts(apiClient: ApiFetch): Promise<TrustedTlsCertDto[]> {
  return apiClient<TrustedTlsCertDto[]>('/api/tls/trusted-certs')
}

export async function revokeTrustedTlsCert(apiClient: ApiFetch, id: string): Promise<void> {
  await apiClient<void>(`/api/tls/trusted-certs/${id}`, { method: 'DELETE' })
}

export async function listRegistryCredentials(
  apiClient: ApiFetch
): Promise<RegistryCredentialDto[]> {
  return apiClient<RegistryCredentialDto[]>('/api/containers/registries')
}

export async function upsertRegistryCredential(
  apiClient: ApiFetch,
  payload: { registryHost: string; username?: string; passwordOrToken: string }
): Promise<RegistryCredentialDto> {
  return apiClient<RegistryCredentialDto>('/api/containers/registries', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export async function deleteRegistryCredential(apiClient: ApiFetch, id: string): Promise<void> {
  await apiClient<void>(`/api/containers/registries/${id}`, { method: 'DELETE' })
}

export async function upsertRepoOverride(
  apiClient: ApiFetch,
  imageRepository: string,
  repoUrl: string
): Promise<RepoOverrideDto> {
  return apiClient<RepoOverrideDto>('/api/containers/repo-overrides', {
    method: 'POST',
    body: JSON.stringify({ imageRepository, repoUrl }),
  })
}
