# Energy Grid Fraud Detection System

A blockchain-based smart contract for monitoring smart meter consumption patterns, detecting energy theft through anomaly analysis, and enforcing automated penalties with transparent audit trails.

## Overview

This Clarity smart contract provides a decentralized platform for utility companies to manage smart meters, track energy consumption, detect anomalies, and handle fraud investigations. The system automatically flags suspicious consumption patterns and generates investigation cases with appropriate penalties.

## Features

- Smart meter registration and lifecycle management
- Real-time consumption monitoring and recording
- Automated anomaly detection based on baseline deviation
- Risk classification system (low, medium, high severity)
- Automated penalty calculation and enforcement
- Investigation case management
- Operator access control system
- Historical consumption audit trails
- Treasury management for collected penalties
- Owner portfolio tracking

## Architecture

### Core Components

**Meter Registry**: Stores smart meter information including owner, location, consumption baseline, current readings, and anomaly counts.

**Consumption History**: Maintains historical records of all meter readings with deviation percentages and timestamps.

**Investigation Cases**: Tracks fraud investigation cases with severity levels, penalties, and resolution status.

**Operator Access**: Controls authorization for grid operators to submit readings and manage the system.

**Owner Portfolios**: Tracks the number of meters owned by each principal.

## Constants

### Error Codes
- `ERR-UNAUTHORIZED-ACCESS (u100)`: Caller lacks required permissions
- `ERR-RESOURCE-NOT-FOUND (u101)`: Requested resource does not exist
- `ERR-DUPLICATE-ENTRY (u102)`: Resource already exists
- `ERR-INVALID-PARAMETERS (u103)`: Invalid input parameters
- `ERR-INSUFFICIENT-FUNDS (u104)`: Insufficient balance for operation
- `ERR-OPERATION-FORBIDDEN (u105)`: Operation not allowed
- `ERR-DEVICE-DISABLED (u106)`: Meter is deactivated
- `ERR-CASE-ALREADY-RESOLVED (u107)`: Case has been closed
- `ERR-INVALID-WALLET-ADDRESS (u108)`: Invalid principal address
- `ERR-OWNERSHIP-VERIFICATION-FAILED (u109)`: Ownership check failed

### Deviation Thresholds
- Low Risk: 150% of baseline consumption
- Medium Risk: 200% of baseline consumption
- High Risk: 300% of baseline consumption

### Penalty Amounts (microSTX)
- Low Severity: 1,000,000 microSTX (1 STX)
- Medium Severity: 5,000,000 microSTX (5 STX)
- High Severity: 10,000,000 microSTX (10 STX)

## Public Functions

### Administrative Functions

#### authorize-operator
Grants operator access to grid management functions.
```clarity
(authorize-operator (operator principal))
```
**Access**: Admin only  
**Returns**: `(ok true)` on success

#### deauthorize-operator
Revokes operator access from grid management.
```clarity
(deauthorize-operator (operator principal))
```
**Access**: Admin only  
**Returns**: `(ok true)` on success

#### register-meter
Registers a new smart meter in the grid network.
```clarity
(register-meter (owner principal) (location (string-ascii 100)))
```
**Access**: Admin only  
**Returns**: `(ok uint)` with new meter ID

#### deactivate-meter
Deactivates a meter from grid operations.
```clarity
(deactivate-meter (meter-id uint))
```
**Access**: Admin or meter owner  
**Returns**: `(ok true)` on success

#### activate-meter
Reactivates a meter for grid operations.
```clarity
(activate-meter (meter-id uint))
```
**Access**: Admin only  
**Returns**: `(ok true)` on success

#### withdraw-funds
Withdraws accumulated penalty funds from treasury.
```clarity
(withdraw-funds (amount uint))
```
**Access**: Admin only  
**Returns**: `(ok true)` on success

### Operator Functions

#### submit-reading
Records a consumption reading and automatically detects anomalies.
```clarity
(submit-reading (meter-id uint) (kwh-reading uint))
```
**Access**: Admin or authorized operator  
**Returns**: Result object with anomaly detection information
```clarity
{
  success: bool,
  anomaly: bool,
  case-id: uint,
  risk: string-ascii
}
```

### Public Functions

#### close-case
Resolves an investigation case and collects the penalty payment.
```clarity
(close-case (case-id uint))
```
**Access**: Any user (caller pays penalty)  
**Returns**: `(ok true)` on success

## Read-Only Functions

#### get-meter-info
Retrieves complete meter registration details.
```clarity
(get-meter-info (meter-id uint))
```
**Returns**: Meter data object or none

#### get-reading-history
Retrieves a specific historical consumption record.
```clarity
(get-reading-history (meter-id uint) (reading-num uint))
```
**Returns**: Reading data object or none

#### get-case-info
Retrieves investigation case details.
```clarity
(get-case-info (case-id uint))
```
**Returns**: Case data object or none

#### get-statistics
Retrieves system-wide statistics.
```clarity
(get-statistics)
```
**Returns**: Statistics object
```clarity
{
  active-meters: uint,
  total-penalties: uint,
  treasury: uint,
  next-meter: uint,
  next-case: uint
}
```

#### check-operator
Checks if a principal has operator authorization.
```clarity
(check-operator (operator principal))
```
**Returns**: `bool`

#### get-portfolio-size
Gets the total number of meters owned by a principal.
```clarity
(get-portfolio-size (owner principal))
```
**Returns**: `uint`

#### get-anomaly-score
Calculates the current deviation percentage for a meter.
```clarity
(get-anomaly-score (meter-id uint))
```
**Returns**: `uint` (percentage)

#### verify-ownership
Verifies if a principal owns a specific meter.
```clarity
(verify-ownership (meter-id uint) (claimed-owner principal))
```
**Returns**: `bool`

## Workflow

### Standard Operation Flow

1. **Setup Phase**
   - Contract owner deploys the contract
   - Admin authorizes grid operators
   - Admin registers smart meters for property owners

2. **Monitoring Phase**
   - Operators submit consumption readings periodically
   - System calculates deviation from baseline
   - Anomalies trigger automatic case creation

3. **Investigation Phase**
   - Cases are classified by severity (low, medium, high)
   - Penalties are automatically calculated
   - Cases remain open until resolved

4. **Resolution Phase**
   - Responsible party closes the case
   - Penalty payment is transferred to contract
   - Funds accumulate in treasury

5. **Treasury Management**
   - Admin withdraws funds as needed
   - System maintains transparent audit trail

## Security Considerations

- Only the contract owner can perform administrative functions
- Operators must be explicitly authorized
- Meter owners can deactivate their own meters
- All financial transactions are atomic and verifiable
- Historical records are immutable once created
- Principal validation prevents zero-address exploits

## Validation Rules

- Meter IDs: 1 to 999,999
- Case IDs: 1 to 999,999
- Physical addresses: 1 to 100 characters
- Consumption readings: minimum 1 kWh
- Principal addresses must be valid (non-zero)