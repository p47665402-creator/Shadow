import React from 'react'
import ScanRunner from '../components/ScanRunner.jsx'

export default function Web() {
  return (
    <ScanRunner
      module="web"
      title="Web Security Scanner"
      subtitle="Security headers, cookie flags, technology fingerprinting and exposure of sensitive paths (GET only, non-destructive)."
    />
  )
}
