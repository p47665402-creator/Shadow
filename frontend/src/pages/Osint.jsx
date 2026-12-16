import React from 'react'
import ScanRunner from '../components/ScanRunner.jsx'

export default function Osint() {
  return (
    <ScanRunner
      module="osint"
      title="OSINT"
      subtitle="Correlation of public data: DNS, WHOIS, certificate transparency logs and live observations for an authorized domain."
    />
  )
}
