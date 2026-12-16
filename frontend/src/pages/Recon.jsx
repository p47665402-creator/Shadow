import React from 'react'
import ScanRunner from '../components/ScanRunner.jsx'

export default function Recon() {
  return (
    <ScanRunner
      module="recon"
      title="Reconnaissance"
      subtitle="Passive DNS analysis, subdomain discovery, WHOIS and TLS metadata for an authorized domain."
    />
  )
}
