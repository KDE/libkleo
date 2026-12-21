/*
    This file is part of libkleopatra
    SPDX-FileCopyrightText: 2026 g10 Code GmbH
    SPDX-FileContributor: Ingo Klöcker <dev@ingo-kloecker.de>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

#include "guihelpers.h"

#include <QGuiApplication>
#include <QScreen>
#include <QWidget>
#include <QWindow>

#include <libkleo_debug.h>

static std::vector<QRect> virtualDesktopScreenRects(const QWidget *widget)
{
    std::vector<QRect> rects;
    const auto virtualSiblings = widget->screen()->virtualSiblings();
    rects.reserve(virtualSiblings.size());
    std::ranges::transform(virtualSiblings, std::back_inserter(rects), [](const auto &screen) {
        return screen->availableGeometry();
    });
    return rects;
}

using AreaType = unsigned long long;

static inline AreaType area(const QRect &rect)
{
    return AreaType(rect.width()) * AreaType(rect.height());
}

static bool rectIsCoveredByRects(const QRect &rect, const std::vector<QRect> &coverRects)
{
    // we assume that the cover rects are pairwise disjoint; this allows us to compare the
    // area of the rect with the sum of the area of the intersections of the rect with the cover rects.
    const AreaType coveredArea = std::accumulate(coverRects.begin(), coverRects.end(), AreaType(0), [rect](AreaType subtotal, const QRect &coverRect) {
        return subtotal + area(rect.intersected(coverRect));
    });
    qCDebug(LIBKLEO_LOG) << __func__ << "coveredArea == area(rect)?" << coveredArea << "==" << area(rect) << "?";
    return coveredArea == area(rect);
}

static inline bool isPlatformWayland()
{
    // copied from KWindowSystem so that we don't have to depend on it just for this simple check
    return QGuiApplication::platformName().startsWith(QLatin1String("wayland"), Qt::CaseInsensitive);
}

void Kleo::resizeAndKeepVisible(QWidget *widget, const QSize &newSize)
{
    if (!widget) {
        return;
    }
    if (!widget->isWindow()) {
        qCDebug(LIBKLEO_LOG) << __func__ << widget << "isn't a window. Ignoring.";
        return;
    }
    if (isPlatformWayland()) {
        // On Wayland we don't bother about keeping the resized window visible because Wayland doesn't allow moving windows;
        // we just call resize and hope that Wayland takes care of the rest (like kwin-xcb does/did)
        widget->resize(newSize);
        return;
    }
    const QWindow *const windowHandle = widget->windowHandle();
    if (!windowHandle) {
        qCWarning(LIBKLEO_LOG) << __func__ << widget << "doesn't have a window handle.";
        return;
    }

    const QMargins frameMargins = windowHandle->frameMargins();
    const QRect oldFrameGeometry = widget->geometry() + frameMargins;
    QRect newFrameGeometry = QRect{widget->geometry().topLeft(), newSize} + frameMargins;

    const auto screenRects = virtualDesktopScreenRects(widget);
    if (const bool resizedFullyVisibleOnVirtualDesktop = rectIsCoveredByRects(newFrameGeometry, screenRects); //
        resizedFullyVisibleOnVirtualDesktop) {
        // nothing to do
    } else if (const bool currentlyFullyVisibleOnVirtualDesktop = rectIsCoveredByRects(oldFrameGeometry, screenRects); //
               !currentlyFullyVisibleOnVirtualDesktop) {
        // if the window is already partially outside of the visible area of the screens of the virtual desktop
        // then don't bother about keeping the resized window visible
    } else if (const QScreen *currentScreen = windowHandle->screen() ? windowHandle->screen()->virtualSiblingAt(oldFrameGeometry.topLeft()) : nullptr; //
               currentScreen && currentScreen->availableGeometry().contains(oldFrameGeometry)) {
        // currently the window is fully visible on one screen -> keep it visible on this screen
        const QRect availableGeometry = currentScreen->availableGeometry();
        if (newFrameGeometry.width() > availableGeometry.width()) {
            // clamp the new geometry to the available screen area
            newFrameGeometry.setLeft(availableGeometry.left());
            newFrameGeometry.setRight(availableGeometry.right());
        } else if (newFrameGeometry.right() > availableGeometry.right()) {
            // move the resized window inside the available screen area
            newFrameGeometry.translate(-(newFrameGeometry.right() - availableGeometry.right()), 0);
        }
        if (newFrameGeometry.height() > availableGeometry.height()) {
            // clamp the new geometry to the available screen area
            newFrameGeometry.setTop(availableGeometry.top());
            newFrameGeometry.setBottom(availableGeometry.bottom());
        } else if (newFrameGeometry.bottom() > availableGeometry.bottom()) {
            // move the resized window inside the available screen area
            newFrameGeometry.translate(0, -(newFrameGeometry.bottom() - availableGeometry.bottom()));
        }
    } else {
        // window is fully visible but extends to multiple screens; we ignore this case because it quickly becomes more complicated than it's worth
    }
    if (newFrameGeometry != oldFrameGeometry) {
        widget->setGeometry(newFrameGeometry - frameMargins);
    }
}
