;; Energy Grid Fraud Detection System Smart Contract
;; A blockchain-based platform for monitoring smart meter consumption patterns,
;; detecting energy theft through anomaly analysis, and enforcing automated penalties.
;; Provides transparent audit trails for utility companies and regulatory compliance.

;; Contract administrator principal
(define-constant contract-owner tx-sender)

;; Error codes for validation and authorization failures
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-RESOURCE-NOT-FOUND (err u101))
(define-constant ERR-DUPLICATE-ENTRY (err u102))
(define-constant ERR-INVALID-PARAMETERS (err u103))
(define-constant ERR-INSUFFICIENT-FUNDS (err u104))
(define-constant ERR-OPERATION-FORBIDDEN (err u105))
(define-constant ERR-DEVICE-DISABLED (err u106))
(define-constant ERR-CASE-ALREADY-RESOLVED (err u107))
(define-constant ERR-INVALID-WALLET-ADDRESS (err u108))
(define-constant ERR-OWNERSHIP-VERIFICATION-FAILED (err u109))

;; Consumption deviation thresholds for risk classification
(define-constant baseline-deviation-low u150)
(define-constant baseline-deviation-medium u200)
(define-constant baseline-deviation-high u300)

;; Penalty amounts in microSTX for different severity levels
(define-constant penalty-amount-low u1000000)
(define-constant penalty-amount-medium u5000000)
(define-constant penalty-amount-high u10000000)

;; System validation limits
(define-constant maximum-address-characters u100)
(define-constant minimum-consumption-reading u1)
(define-constant maximum-meter-id u999999)
(define-constant maximum-case-id u999999)

;; Global counters and treasury tracking
(define-data-var active-meters-count uint u0)
(define-data-var accumulated-penalties uint u0)
(define-data-var treasury-balance uint u0)
(define-data-var next-meter-id uint u1)
(define-data-var next-case-id uint u1)

;; Smart meter registration with consumption tracking
(define-map meter-registry
  { meter-id: uint }
  {
    owner-principal: principal,
    physical-address: (string-ascii 100),
    baseline-kwh: uint,
    current-reading-kwh: uint,
    last-updated-height: uint,
    reading-count: uint,
    active-status: bool,
    anomaly-count: uint
  }
)

;; Historical consumption records for audit trails
(define-map consumption-history
  { meter-id: uint, reading-number: uint }
  {
    consumption-kwh: uint,
    recorded-height: uint,
    timestamp-height: uint,
    deviation-percent: uint
  }
)

;; Fraud investigation case tracking
(define-map investigation-cases
  { case-id: uint }
  {
    meter-id: uint,
    opened-height: uint,
    severity-level: (string-ascii 10),
    penalty-microstx: uint,
    resolved-status: bool,
    resolution-height: (optional uint)
  }
)

;; Authorized grid operator access control
(define-map operator-access
  { operator-principal: principal }
  { authorized: bool }
)

;; Property owner meter portfolios
(define-map owner-portfolios
  { owner-principal: principal }
  { meter-count: uint }
)

;; Validate principal is not zero address
(define-private (valid-principal (wallet principal))
  (not (is-eq wallet 'SP000000000000000000002Q6VF78))
)

;; Validate meter identifier within acceptable range
(define-private (valid-meter-id (meter-id uint))
  (and 
    (> meter-id u0)
    (<= meter-id maximum-meter-id)
  )
)

;; Validate case identifier within acceptable range
(define-private (valid-case-id (case-id uint))
  (and 
    (> case-id u0)
    (<= case-id maximum-case-id)
  )
)

;; Validate consumption reading is within bounds
(define-private (valid-consumption (kwh uint))
  (and 
    (>= kwh minimum-consumption-reading)
    (<= kwh u999999999)
  )
)

;; Validate address string format and length
(define-private (valid-address (address (string-ascii 100)))
  (and 
    (> (len address) u0)
    (<= (len address) maximum-address-characters)
  )
)

;; Check if caller is contract administrator
(define-private (is-admin)
  (is-eq tx-sender contract-owner)
)

;; Check if principal has operator authorization
(define-private (is-operator (operator principal))
  (default-to false 
    (get authorized 
      (map-get? operator-access { operator-principal: operator })
    )
  )
)

;; Verify caller owns specified meter
(define-private (owns-meter (meter-id uint) (caller principal))
  (match (map-get? meter-registry { meter-id: meter-id })
    meter-data (is-eq (get owner-principal meter-data) caller)
    false
  )
)

;; Check if meter exists in registry
(define-private (meter-exists (meter-id uint))
  (is-some (map-get? meter-registry { meter-id: meter-id }))
)

;; Check if case exists in database
(define-private (case-exists (case-id uint))
  (is-some (map-get? investigation-cases { case-id: case-id }))
)

;; Calculate percentage deviation from baseline consumption
(define-private (compute-deviation (baseline uint) (current uint))
  (if (is-eq baseline u0)
    u100
    (/ (* current u100) baseline)
  )
)

;; Classify risk level based on deviation percentage
(define-private (classify-risk (deviation uint))
  (if (>= deviation baseline-deviation-high)
    "high"
    (if (>= deviation baseline-deviation-medium)
      "medium"
      (if (>= deviation baseline-deviation-low)
        "low"
        "normal"
      )
    )
  )
)

;; Calculate penalty based on severity classification
(define-private (calculate-penalty (severity (string-ascii 10)))
  (if (is-eq severity "high")
    penalty-amount-high
    (if (is-eq severity "medium")
      penalty-amount-medium
      (if (is-eq severity "low")
        penalty-amount-low
        u0
      )
    )
  )
)

;; Grant operator access to grid management functions
(define-public (authorize-operator (operator principal))
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (valid-principal operator) ERR-INVALID-WALLET-ADDRESS)
    (asserts! (not (is-eq operator contract-owner)) ERR-INVALID-PARAMETERS)
    
    (map-set operator-access 
      { operator-principal: operator } 
      { authorized: true }
    )
    (ok true)
  )
)

;; Revoke operator access from grid management
(define-public (deauthorize-operator (operator principal))
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (valid-principal operator) ERR-INVALID-WALLET-ADDRESS)
    
    (map-set operator-access 
      { operator-principal: operator } 
      { authorized: false }
    )
    (ok true)
  )
)

;; Register new smart meter in grid network
(define-public (register-meter (owner principal) (location (string-ascii 100)))
  (let (
    (new-id (var-get next-meter-id))
    (portfolio (default-to { meter-count: u0 } 
      (map-get? owner-portfolios { owner-principal: owner })
    ))
  )
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (valid-principal owner) ERR-INVALID-WALLET-ADDRESS)
    (asserts! (valid-address location) ERR-INVALID-PARAMETERS)
    
    (map-set meter-registry
      { meter-id: new-id }
      {
        owner-principal: owner,
        physical-address: location,
        baseline-kwh: u0,
        current-reading-kwh: u0,
        last-updated-height: block-height,
        reading-count: u0,
        active-status: true,
        anomaly-count: u0
      }
    )
    
    (map-set owner-portfolios
      { owner-principal: owner }
      { meter-count: (+ (get meter-count portfolio) u1) }
    )
    
    (var-set next-meter-id (+ new-id u1))
    (var-set active-meters-count (+ (var-get active-meters-count) u1))
    
    (ok new-id)
  )
)

;; Deactivate meter from grid operations
(define-public (deactivate-meter (meter-id uint))
  (let (
    (meter-data (unwrap! (map-get? meter-registry { meter-id: meter-id }) ERR-RESOURCE-NOT-FOUND))
  )
    (asserts! (valid-meter-id meter-id) ERR-INVALID-PARAMETERS)
    (asserts! (or (is-admin) (owns-meter meter-id tx-sender)) ERR-UNAUTHORIZED-ACCESS)
    
    (map-set meter-registry
      { meter-id: meter-id }
      (merge meter-data { active-status: false })
    )
    
    (ok true)
  )
)

;; Reactivate meter for grid operations
(define-public (activate-meter (meter-id uint))
  (let (
    (meter-data (unwrap! (map-get? meter-registry { meter-id: meter-id }) ERR-RESOURCE-NOT-FOUND))
  )
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (valid-meter-id meter-id) ERR-INVALID-PARAMETERS)
    
    (map-set meter-registry
      { meter-id: meter-id }
      (merge meter-data { active-status: true })
    )
    
    (ok true)
  )
)

;; Record consumption reading and detect anomalies
(define-public (submit-reading (meter-id uint) (kwh-reading uint))
  (let (
    (meter-data (unwrap! (map-get? meter-registry { meter-id: meter-id }) ERR-RESOURCE-NOT-FOUND))
    (baseline (get baseline-kwh meter-data))
    (deviation (compute-deviation baseline kwh-reading))
    (risk (classify-risk deviation))
    (new-count (+ (get reading-count meter-data) u1))
  )
    (asserts! (or (is-admin) (is-operator tx-sender)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (valid-meter-id meter-id) ERR-INVALID-PARAMETERS)
    (asserts! (valid-consumption kwh-reading) ERR-INVALID-PARAMETERS)
    (asserts! (get active-status meter-data) ERR-DEVICE-DISABLED)
    
    (map-set consumption-history
      { meter-id: meter-id, reading-number: new-count }
      {
        consumption-kwh: kwh-reading,
        recorded-height: block-height,
        timestamp-height: block-height,
        deviation-percent: deviation
      }
    )
    
    (map-set meter-registry
      { meter-id: meter-id }
      (merge meter-data {
        current-reading-kwh: kwh-reading,
        last-updated-height: block-height,
        reading-count: new-count,
        baseline-kwh: (if (is-eq baseline u0) kwh-reading baseline),
        anomaly-count: (if (not (is-eq risk "normal"))
                        (+ (get anomaly-count meter-data) u1)
                        (get anomaly-count meter-data))
      })
    )
    
    (if (not (is-eq risk "normal"))
      (let (
        (new-case (var-get next-case-id))
        (penalty (calculate-penalty risk))
      )
        (map-set investigation-cases
          { case-id: new-case }
          {
            meter-id: meter-id,
            opened-height: block-height,
            severity-level: risk,
            penalty-microstx: penalty,
            resolved-status: false,
            resolution-height: none
          }
        )
        (var-set next-case-id (+ new-case u1))
        (var-set accumulated-penalties (+ (var-get accumulated-penalties) penalty))
        (ok { 
          success: true, 
          anomaly: true, 
          case-id: new-case, 
          risk: risk 
        })
      )
      (ok { 
        success: true, 
        anomaly: false, 
        case-id: u0, 
        risk: "normal" 
      })
    )
  )
)

;; Resolve investigation and collect penalty payment
(define-public (close-case (case-id uint))
  (let (
    (case-data (unwrap! (map-get? investigation-cases { case-id: case-id }) ERR-RESOURCE-NOT-FOUND))
    (penalty (get penalty-microstx case-data))
  )
    (asserts! (valid-case-id case-id) ERR-INVALID-PARAMETERS)
    (asserts! (not (get resolved-status case-data)) ERR-CASE-ALREADY-RESOLVED)
    
    (try! (stx-transfer? penalty tx-sender (as-contract tx-sender)))
    
    (map-set investigation-cases
      { case-id: case-id }
      (merge case-data {
        resolved-status: true,
        resolution-height: (some block-height)
      })
    )
    
    (var-set treasury-balance (+ (var-get treasury-balance) penalty))
    
    (ok true)
  )
)

;; Withdraw accumulated funds from treasury
(define-public (withdraw-funds (amount uint))
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (> amount u0) ERR-INVALID-PARAMETERS)
    (asserts! (<= amount (var-get treasury-balance)) ERR-INSUFFICIENT-FUNDS)
    
    (try! (as-contract (stx-transfer? amount tx-sender contract-owner)))
    (var-set treasury-balance (- (var-get treasury-balance) amount))
    
    (ok true)
  )
)

;; Retrieve meter registration details
(define-read-only (get-meter-info (meter-id uint))
  (if (valid-meter-id meter-id)
    (map-get? meter-registry { meter-id: meter-id })
    none
  )
)

;; Retrieve historical consumption record
(define-read-only (get-reading-history (meter-id uint) (reading-num uint))
  (if (and (valid-meter-id meter-id) (> reading-num u0))
    (map-get? consumption-history { meter-id: meter-id, reading-number: reading-num })
    none
  )
)

;; Retrieve investigation case details
(define-read-only (get-case-info (case-id uint))
  (if (valid-case-id case-id)
    (map-get? investigation-cases { case-id: case-id })
    none
  )
)

;; Retrieve system-wide statistics
(define-read-only (get-statistics)
  {
    active-meters: (var-get active-meters-count),
    total-penalties: (var-get accumulated-penalties),
    treasury: (var-get treasury-balance),
    next-meter: (var-get next-meter-id),
    next-case: (var-get next-case-id)
  }
)

;; Check operator authorization status
(define-read-only (check-operator (operator principal))
  (if (valid-principal operator)
    (is-operator operator)
    false
  )
)

;; Get owner's total meter count
(define-read-only (get-portfolio-size (owner principal))
  (if (valid-principal owner)
    (default-to u0 (get meter-count (map-get? owner-portfolios { owner-principal: owner })))
    u0
  )
)

;; Calculate current deviation score for meter
(define-read-only (get-anomaly-score (meter-id uint))
  (if (valid-meter-id meter-id)
    (match (map-get? meter-registry { meter-id: meter-id })
      meter-info (compute-deviation 
                   (get baseline-kwh meter-info) 
                   (get current-reading-kwh meter-info))
      u0
    )
    u0
  )
)

;; Verify ownership of specified meter
(define-read-only (verify-ownership (meter-id uint) (claimed-owner principal))
  (if (and (valid-meter-id meter-id) (valid-principal claimed-owner))
    (owns-meter meter-id claimed-owner)
    false
  )
)