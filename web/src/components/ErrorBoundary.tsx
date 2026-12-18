import { Component, type ErrorInfo, type ReactNode } from "react";
import { FlintIcon } from "./FlintIcon";

interface ErrorBoundaryProps {
  children: ReactNode;
  resetKey?: string | number;
  onResetToOverview?: () => void;
}

interface ErrorBoundaryState {
  error: Error | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Swarm Governor UI error:", error, info.componentStack);
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (this.state.error !== null && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ error: null });
    }
  }

  private handleRetry = () => {
    this.setState({ error: null });
  };

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;

    return (
      <section
        role="alert"
        className="flint-surface mx-auto my-[var(--space-8)] max-w-2xl border-2 border-[var(--color-status-danger)] p-[var(--component-card-padding)]"
      >
        <div className="flex items-start gap-[var(--space-3)]">
          <FlintIcon
            role="error"
            size={20}
            className="mt-0.5 shrink-0 text-[var(--color-status-danger)]"
          />
          <div className="flex min-w-0 flex-1 flex-col gap-[var(--space-3)]">
            <div>
              <div className="flint-eyebrow text-[var(--color-status-danger)]">
                View render error
              </div>
              <h2 className="flint-heading mt-1 text-[var(--color-text-default)]">
                Something went wrong while rendering this view
              </h2>
            </div>

            <pre className="flint-code-block max-h-40 overflow-auto whitespace-pre-wrap break-words p-[var(--space-3)] text-[var(--color-text-muted)]">
              {error.message || String(error)}
            </pre>

            <div className="flex flex-wrap items-center gap-[var(--space-2)]">
              <button type="button" onClick={this.handleRetry} className="flint-btn-primary">
                Try again
              </button>
              {this.props.onResetToOverview && (
                <button
                  type="button"
                  onClick={() => {
                    this.setState({ error: null });
                    this.props.onResetToOverview?.();
                  }}
                  className="flint-btn-secondary"
                >
                  Return to overview
                </button>
              )}
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="flint-btn-ghost"
              >
                Reload page
              </button>
            </div>
          </div>
        </div>
      </section>
    );
  }
}
