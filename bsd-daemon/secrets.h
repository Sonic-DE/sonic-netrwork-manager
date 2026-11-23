/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "dbustypes.h"

/*!
 * The secret keys of NetworkManager's settings and their flags. A secret whose flags are 0 is
 * owned by the system and kept by the daemon; agent-owned and not-saved secrets never are.
 */
namespace Secrets {
// The settings without any secrets, as GetSettings returns them.
VariantMapMap removed(const VariantMapMap &settings);
// Only the secrets, of one setting or of all when setting is empty, as GetSecrets returns them.
VariantMapMap only(const VariantMapMap &settings, const QString &setting);
// The settings with only the secrets the system owns.
VariantMapMap systemOwned(const VariantMapMap &settings);
// Only the secrets an agent keeps (flag 1), as SaveSecrets hands them to the agent.
VariantMapMap agentOwned(const VariantMapMap &settings);
// Whether a setting, or any when setting is empty, has a secret an agent keeps.
bool hasAgentOwned(const VariantMapMap &settings, const QString &setting);
// The settings with the secrets merged in, as an agent's GetSecrets answer gives them.
VariantMapMap merged(const VariantMapMap &settings, const VariantMapMap &secrets);
// The updated settings, plus the previous system-owned secrets the update left out.
VariantMapMap withPreviousSecrets(const VariantMapMap &updated, const VariantMapMap &previous);
}
