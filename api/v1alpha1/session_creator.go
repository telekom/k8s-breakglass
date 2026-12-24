// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

// SessionCreatorVerb is the RBAC verb on breakglasssessions or debugsessions
// that allows a principal other than the breakglass service to create sessions
// directly and so set their requester fields. Ordinary create is not enough.
const SessionCreatorVerb = "set-requester"
