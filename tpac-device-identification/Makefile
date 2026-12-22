include $(TOPDIR)/rules.mk

PKG_NAME:=tpac-device-identification
PKG_VERSION:=0.2.0
PKG_RELEASE:=4
PKG_LICENSE:=GPL-3.0-only
PKGARCH:=all

include $(INCLUDE_DIR)/package.mk

define Package/tpac-device-identification
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Local client identification and AP capability profiles for TPAC
  DEPENDS:=+tpac +ca-bundle
endef

define Package/tpac-device-identification/description
  Optional offline identity rules, OUI index, device icons and AP profiles.
  Loaded by tpacd 0.2.0 or later. No independent network service is needed.
endef

define Build/Compile
endef

define Package/tpac-device-identification/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] || touch -c /usr/lib/tpac_identification/__init__.py
endef

define Package/tpac-device-identification/install
	$(INSTALL_DIR) $(1)/usr/lib/tpac_identification $(1)/etc/hotplug.d/dhcp
	$(INSTALL_DATA) ./files/usr/lib/tpac_identification/*.py $(1)/usr/lib/tpac_identification/
	$(INSTALL_DATA) ./files/usr/lib/tpac_identification/*.db $(1)/usr/lib/tpac_identification/
	$(INSTALL_DATA) ./files/usr/lib/tpac_identification/NOTICE $(1)/usr/lib/tpac_identification/
	$(INSTALL_DATA) ./files/etc/hotplug.d/dhcp/90-tpac-identification $(1)/etc/hotplug.d/dhcp/
	$(CP) ./files/www $(1)/
endef

$(eval $(call BuildPackage,tpac-device-identification))
