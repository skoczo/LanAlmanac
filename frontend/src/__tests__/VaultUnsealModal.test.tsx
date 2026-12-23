import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { VaultUnsealModal } from '../components/VaultUnsealModal'

const mockApiClient = vi.fn()
const mockRefreshStatus = vi.fn()
const mockSetShowUnsealModal = vi.fn()

let mockVaultState = {
  initialized: true,
  sealed: true,
  autoUnsealEnabled: false,
  showUnsealModal: true,
  setShowUnsealModal: mockSetShowUnsealModal,
  refreshStatus: mockRefreshStatus,
  setLocalStatus: vi.fn(),
}

vi.mock('../lib/vault/vault-context', () => ({
  useVault: () => mockVaultState,
}))

vi.mock('../lib/auth/auth-context', () => ({
  useAuth: () => ({
    apiClient: mockApiClient,
  }),
}))

describe('VaultUnsealModal', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockVaultState = {
      ...mockVaultState,
      sealed: true,
      autoUnsealEnabled: false,
      showUnsealModal: true,
    }
  })

  it('renders even when autoUnsealEnabled is true if vault is sealed', () => {
    mockVaultState.autoUnsealEnabled = true

    render(<VaultUnsealModal />)

    expect(screen.getByText('Vault Sealed')).toBeInTheDocument()
    expect(screen.getByLabelText('Master Password')).toBeInTheDocument()
  })

  it('displays server error when unseal fails with invalid passcode', async () => {
    mockApiClient.mockRejectedValueOnce(new Error('Invalid server passcode'))

    render(<VaultUnsealModal />)

    fireEvent.change(screen.getByLabelText('Master Password'), {
      target: { value: 'wrong-password' },
    })
    fireEvent.click(screen.getByRole('button', { name: /unseal vault/i }))

    await waitFor(() => {
      expect(screen.getByText('Invalid server passcode')).toBeInTheDocument()
    })
    expect(mockSetShowUnsealModal).not.toHaveBeenCalledWith(false)
  })
})
