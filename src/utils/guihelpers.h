/*
    This file is part of libkleopatra
    SPDX-FileCopyrightText: 2026 g10 Code GmbH
    SPDX-FileContributor: Ingo Klöcker <dev@ingo-kloecker.de>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#pragma once

#include "kleo_export.h"

class QSize;
class QWidget;

namespace Kleo
{

/**
 * Resizes the window making sure it stays fully visible.
 *
 * The window \a window is resized to \a newSize limited to the available size
 * of the virtual desktop. If necessary the window is moved to keep it inside of
 * the virtual desktop. The size of the window frame is taken into account.
 *
 * If the widget \a window isn't a window then the widget isn't resized.
 *
 * Known limitations: If the screens belonging to the virtual desktop have different
 * sizes then the window might not stay fully visible.
 *
 * \sa QWidget::isWindow, QScreen::availableVirtualGeometry, QWindow::frameMargins
 */
KLEO_EXPORT void resizeAndKeepVisible(QWidget *window, const QSize &newSize);

}
