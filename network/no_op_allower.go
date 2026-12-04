// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package network

import "lux.network/ids"

// NoOpAllower is an Allower that always returns true
var NoOpAllower Allower = noOpAllower{}

type noOpAllower struct{}

func (noOpAllower) IsAllowed(ids.NodeID, bool) bool {
	return true
}
