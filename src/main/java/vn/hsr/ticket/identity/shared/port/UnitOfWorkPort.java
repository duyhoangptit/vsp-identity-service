package vn.hsr.ticket.identity.shared.port;

import java.util.function.Supplier;

/**
 * Ranh giới transaction do tầng application điều khiển, nhưng không phụ thuộc Spring.
 * Quy tắc baseline: không để một transaction bao trùm nhiều module, và không gọi HTTP ra ngoài trong transaction.
 */
public interface UnitOfWorkPort {

    <T> T execute(Supplier<T> work);

    default void run(Runnable work) {
        execute(() -> {
            work.run();
            return null;
        });
    }
}
