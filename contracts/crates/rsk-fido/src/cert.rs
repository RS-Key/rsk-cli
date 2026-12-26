// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

pub(crate) const ATT_CHAIN_MAX_CERTS: usize = 4;
pub(crate) const ATT_CHAIN_MAX: usize = min3(CHAIN_CAP_STORE, CHAIN_CAP_MAC, CHAIN_CAP_RESPONSE);
