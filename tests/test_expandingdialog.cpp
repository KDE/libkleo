/*
    This file is part of libkleopatra's test suite.
    SPDX-FileCopyrightText: 2026 g10 Code GmbH
    SPDX-FileContributor: Ingo Klöcker <dev@ingo-kloecker.de>

    SPDX-License-Identifier: GPL-2.0-only
*/

#include <utils/guihelpers.h>

#include <QApplication>
#include <QCheckBox>
#include <QDialog>
#include <QEvent>
#include <QLabel>
#include <QLoggingCategory>
#include <QMainWindow>
#include <QMoveEvent>
#include <QPushButton>
#include <QResizeEvent>
#include <QVBoxLayout>

class ExpandingDialog : public QDialog
{
    Q_OBJECT
public:
    ExpandingDialog(QWidget *parent = nullptr);

private:
    bool event(QEvent *e) override;

private:
    QCheckBox *mRestrictToScreenCheckBox = nullptr;
    bool mButtonClicked = false;
};

Q_LOGGING_CATEGORY(lcExpandingDialog, "org.kde.expandingdialog");

ExpandingDialog::ExpandingDialog(QWidget *parent)
    : QDialog{parent}
{
    auto layout = new QVBoxLayout{this};

    layout->addWidget(new QLabel{QStringLiteral("Top"), this});

    mRestrictToScreenCheckBox = new QCheckBox{QStringLiteral("Restrict to screen"), this};
    mRestrictToScreenCheckBox->setChecked(true);
    layout->addWidget(mRestrictToScreenCheckBox);

    layout->addStretch(1);
    {
        auto button = new QPushButton{QStringLiteral("Increase height by 100 pixels"), this};
        layout->addWidget(button);
        connect(button, &QPushButton::clicked, this, [this]() {
            mButtonClicked = true;
            if (mRestrictToScreenCheckBox->isChecked()) {
                Kleo::resizeAndKeepVisible(this, size() + QSize{0, 100});
            } else {
                resize(size() + QSize{0, 100});
            }
        });
    }
    {
        auto button = new QPushButton{QStringLiteral("Increase width by 100 pixels"), this};
        layout->addWidget(button);
        connect(button, &QPushButton::clicked, this, [this]() {
            mButtonClicked = true;
            if (mRestrictToScreenCheckBox->isChecked()) {
                Kleo::resizeAndKeepVisible(this, size() + QSize{100, 0});
            } else {
                resize(size() + QSize{100, 0});
            }
        });
    }
    layout->addStretch(1);
    layout->addWidget(new QLabel{QStringLiteral("Bottom"), this});
}

bool ExpandingDialog::event(QEvent *e)
{
    if (e->type() == QEvent::Move) {
        auto moveEvent = static_cast<QMoveEvent *>(e);
        qCWarning(lcExpandingDialog) << this << "received" << moveEvent;
        // enable the following to find out where the move event comes from
        // if (mButtonClicked) {
        //     qCWarning(lcExpandingDialog) << this << "crashing now...";
        //     delete (char *)0xdead;
        // }
    } else if (e->type() == QEvent::Resize) {
        auto resizeEvent = static_cast<QResizeEvent *>(e);
        qCWarning(lcExpandingDialog) << this << "received" << resizeEvent;
    }

    return QDialog::event(e);
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);

    auto dialog = new ExpandingDialog;

    dialog->show();

    return app.exec();
}

#include "test_expandingdialog.moc"
