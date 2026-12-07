---
version: alpha
name: 意构加速管理后台
description: 桌面品牌与页标题共用一行，玻璃导航与业务内容共用下一行。
colors:
  primary: "#0088FF"
  foreground: "rgb(0 0 0 / 0.88)"
  glass: "rgb(255 255 255 / 0.72)"
typography:
  brand:
    fontFamily: "Ubuntu, PingFang SC, Hiragino Sans GB, Microsoft YaHei, system-ui, sans-serif"
    fontSize: 1rem
    fontWeight: 650
    letterSpacing: -0.015em
  title:
    fontFamily: "Ubuntu, PingFang SC, Hiragino Sans GB, Microsoft YaHei, system-ui, sans-serif"
    fontSize: 1rem
    fontWeight: 650
    letterSpacing: -0.028em
  body:
    fontFamily: "Ubuntu, PingFang SC, Hiragino Sans GB, Microsoft YaHei, system-ui, sans-serif"
    fontSize: 0.8125rem
    lineHeight: 1.45
rounded:
  island: 22px
spacing:
  brand-gap: 8px
  header-gap: 18px
components:
  navigation-island:
    backgroundColor: "{colors.glass}"
    rounded: "{rounded.island}"
  brand-mark:
    size: 1.875rem
  brand-name:
    typography: "{typography.brand}"
    textColor: "{colors.foreground}"
---

## Overview

后台名称统一为「意构加速」。保留单色 Y 标识，让用户从导航和浏览器标签辨认当前产品。

## Typography

品牌名与右侧页标题共用同一字号，在桌面和窄屏下均保持一致。品牌、页标题、表格和控件的西文使用 Ubuntu，中文按设备回退到苹方或微软雅黑。字号随浏览器的默认文字大小缩放。辅助信息比正文小一档，IP、端口和等宽数字使用 Ubuntu Mono。

## Layout

桌面工作区靠左铺宽。透明底 Logo 和「意构加速」在左侧栏上方组成一行，整体对准菜单的水平中心。右侧是页标题与工具栏。玻璃菜单和右侧第一张列表卡片的顶边落在同一条线上。工具栏内容换行时，两侧共同下移。窄屏将品牌和当前页名放入顶部导航，菜单以抽屉展示。

## Voice & Content Strategy

正式后台只展示品牌名；演示环境另标「演示数据」。桌面与手机导航使用「用户管理」「公司节点」「登录设备」，页标题跟随当前入口。表头继续使用「用户」「节点」「设备」等字段名。
