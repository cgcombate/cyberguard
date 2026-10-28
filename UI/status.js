import {state} from './state.js';
import {ageSeconds} from './state.js';

export function statusRule(st) {
  if (st.apiError) {
    const isNetwork = st.apiError.startsWith('NETWORK_ERROR');
    return {
      kind: 'error', cls: 'red', icon: 'warn',
      label: isNetwork ? 'SERVICE UNREACHABLE' : 'API ERROR',
      title: isNetwork
        ? 'CyberGuard service unreachable'
        : st.apiError.replace('NETWORK_ERROR: ', 'API error '),
      message: st.apiError.replace('NETWORK_ERROR: ', '')
    };
  }
  const data = st.status || {};
  if (data.active_alerts > 0) {
    return {
      kind: 'alert', cls: 'red', icon: 'warn',
      label: 'ACTIVE ALERT',
      title: `${data.active_alerts} active alert(s) - attention needed`,
      message: 'Open the Alerts page to dismiss the alert or disconnect the affected computer.'
    };
  }
  const fm = (data.components || []).find(c => c.component === 'file_monitor');
  const stale = fm ? ageSeconds(fm.last_seen) > STALE_SECONDS : true;
  const monitoring = fm ? fm.state === 'monitoring' : false;
  if (!fm || stale || !monitoring) {
    return {
      kind: 'off', cls: 'orange', icon: 'warn',
      label: 'PROTECTION OFF',
      title: 'Protection off - monitor heartbeat stale',
      message: 'The file monitor has not checked in recently. Start monitoring to resume protection.'
    };
  }
  return {
    kind: 'ok', cls: 'green', icon: 'ok',
    label: 'PROTECTED',
    title: 'Your store is protected',
    message: ''
  };
}
