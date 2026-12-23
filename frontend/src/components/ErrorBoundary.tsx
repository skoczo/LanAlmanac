import React from 'react'
import { AlertTriangle, RotateCcw } from 'lucide-react'

interface ErrorBoundaryProps {
  children: React.ReactNode
}

interface ErrorBoundaryState {
  hasError: boolean
  errorMessage: string
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props)
    this.state = { hasError: false, errorMessage: '' }
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: error?.message || 'An unexpected UI error occurred.',
    }
  }

  override componentDidCatch(error: Error, errorInfo: React.ErrorInfo): void {
    console.error('Route ErrorBoundary caught error:', error, errorInfo)
  }

  private handleReset = () => {
    this.setState({ hasError: false, errorMessage: '' })
  }

  override render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="max-w-xl mx-auto my-12 p-6 rounded-2xl bg-bg-surface border border-accent-danger/30 text-text-primary space-y-4"
        >
          <div className="flex items-center gap-3 text-accent-danger">
            <AlertTriangle className="w-6 h-6 flex-shrink-0" />
            <h2 className="text-lg font-semibold">Something went wrong in this view</h2>
          </div>
          <p className="text-sm text-text-secondary break-words">{this.state.errorMessage}</p>
          <div className="flex gap-3">
            <button
              type="button"
              onClick={this.handleReset}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-accent-primary text-bg-base text-sm font-semibold hover:bg-accent-primary/90 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4" />
              Retry View
            </button>
            <button
              type="button"
              onClick={() => window.location.assign('/')}
              className="px-4 py-2 rounded-lg bg-bg-surface-raised border border-border-subtle text-sm font-medium text-text-primary hover:border-accent-primary cursor-pointer"
            >
              Return to Dashboard
            </button>
          </div>
        </div>
      )
    }

    return this.props.children
  }
}

