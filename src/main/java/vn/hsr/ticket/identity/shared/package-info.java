/** Kernel và cổng dùng chung: mở cho mọi module (tương đương platform-* khi có Nexus). */
@ApplicationModule(type = ApplicationModule.Type.OPEN)
package vn.hsr.ticket.identity.shared;

import org.springframework.modulith.ApplicationModule;
