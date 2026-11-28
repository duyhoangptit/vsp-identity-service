package com.vsp.identity.shared.infrastructure.tx;

import java.util.function.Supplier;
import org.springframework.transaction.support.TransactionTemplate;
import com.vsp.identity.shared.port.UnitOfWorkPort;

/** Chạy khối công việc trong một transaction; lồng nhau thì dùng lại transaction hiện có. */
public class SpringUnitOfWork implements UnitOfWorkPort {

    private final TransactionTemplate template;

    public SpringUnitOfWork(TransactionTemplate template) {
        this.template = template;
    }

    @Override
    public <T> T execute(Supplier<T> work) {
        return template.execute(status -> work.get());
    }
}
