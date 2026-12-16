import React from 'react'
import ScanRunner from '../components/ScanRunner.jsx'

export default function Network() {
  return (
    <ScanRunner
      module="network"
      title="Network Scanner"
      subtitle="Bounded TCP port discovery and service banner grabbing on an authorized host. Connect-scan only — no destructive probes."
      showPorts
    />
  )
}
