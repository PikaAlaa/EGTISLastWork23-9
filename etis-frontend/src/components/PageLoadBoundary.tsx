import { Component, type ReactNode } from 'react';
import { Alert, Button } from '@mui/material';

type Props = { message: string; retryLabel: string; children: ReactNode };

/** Shows a retry message when a lazily loaded page chunk cannot be fetched (for example after a rebuild). */
export class PageLoadBoundary extends Component<Props, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Alert severity="error" role="alert"
        action={<Button color="inherit" size="small" onClick={() => window.location.reload()}>{this.props.retryLabel}</Button>}>
        {this.props.message}
      </Alert>
    );
  }
}
