package com.secureauth.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import com.secureauth.common.ClientRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@ExtendWith(OutputCaptureExtension.class)
class AuditServiceTest {

    private static final String EVENT = "TEST_EVENT";
    private static final ClientRequest CLIENT =
            new ClientRequest("203.0.113.10", "JUnit", "corr-audit-1");
    private static final UUID USER_ID = UUID.fromString("00000000-0000-0000-0000-0000000000aa");

    private final AuditRecordWriter writer = mock(AuditRecordWriter.class);
    private final AuditService service = new AuditService(writer);

    @AfterEach
    void clearTransactionState() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
        TransactionSynchronizationManager.setActualTransactionActive(false);
    }

    @Test
    void successEventIsWrittenImmediatelyWithoutTransaction() {
        service.record(EVENT, AuditOutcome.SUCCESS, USER_ID, "user@example.com", CLIENT, Map.of());

        verify(writer).write(
                EVENT,
                AuditOutcome.SUCCESS,
                USER_ID,
                "user@example.com",
                "203.0.113.10",
                "JUnit",
                "corr-audit-1",
                Map.of());
    }

    @Test
    void failureEventIsWrittenImmediatelyWithoutTransaction() {
        service.record(EVENT, AuditOutcome.FAILURE, USER_ID, "user@example.com", CLIENT, Map.of());

        verify(writer).write(
                eq(EVENT),
                eq(AuditOutcome.FAILURE),
                eq(USER_ID),
                eq("user@example.com"),
                eq("203.0.113.10"),
                eq("JUnit"),
                eq("corr-audit-1"),
                eq(Map.of()));
    }

    @Test
    void successEventInsideTransactionWaitsForCommit() {
        beginTransaction();

        service.record(EVENT, AuditOutcome.SUCCESS, USER_ID, "user@example.com", CLIENT, Map.of());

        verifyNoInteractions(writer);

        commitSynchronizations();

        verify(writer).write(
                EVENT,
                AuditOutcome.SUCCESS,
                USER_ID,
                "user@example.com",
                "203.0.113.10",
                "JUnit",
                "corr-audit-1",
                Map.of());
    }

    @Test
    void successEventInsideRolledBackTransactionIsNotWritten() {
        beginTransaction();

        service.record(EVENT, AuditOutcome.SUCCESS, USER_ID, "user@example.com", CLIENT, Map.of());
        rollbackSynchronizations();

        verifyNoInteractions(writer);
    }

    @Test
    void failureEventInsideTransactionIsWrittenImmediatelyAndSurvivesRollback() {
        beginTransaction();

        service.record(EVENT, AuditOutcome.FAILURE, USER_ID, "user@example.com", CLIENT, Map.of());

        verify(writer).write(
                EVENT,
                AuditOutcome.FAILURE,
                USER_ID,
                "user@example.com",
                "203.0.113.10",
                "JUnit",
                "corr-audit-1",
                Map.of());

        rollbackSynchronizations();

        verify(writer).write(
                EVENT,
                AuditOutcome.FAILURE,
                USER_ID,
                "user@example.com",
                "203.0.113.10",
                "JUnit",
                "corr-audit-1",
                Map.of());
    }

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    void deferredSuccessUsesSnapshotOfDetails() {
        beginTransaction();
        Map<String, Object> mutableDetails = new LinkedHashMap<>();
        mutableDetails.put("reason", "initial");

        service.record(EVENT, AuditOutcome.SUCCESS, USER_ID, "user@example.com", CLIENT, mutableDetails);
        mutableDetails.put("reason", "mutated");

        commitSynchronizations();

        ArgumentCaptor<Map> detailsCaptor = ArgumentCaptor.forClass(Map.class);
        verify(writer).write(
                eq(EVENT),
                eq(AuditOutcome.SUCCESS),
                eq(USER_ID),
                eq("user@example.com"),
                eq("203.0.113.10"),
                eq("JUnit"),
                eq("corr-audit-1"),
                detailsCaptor.capture());
        assertThat(detailsCaptor.getValue()).containsEntry("reason", "initial");
    }

    @Test
    void writerFailureIsLoggedAndDoesNotPropagate(CapturedOutput output) {
        doThrow(new IllegalStateException("audit database down"))
                .when(writer)
                .write(any(), any(), any(), any(), any(), any(), any(), any());

        assertThatCode(() -> service.record(
                        EVENT,
                        AuditOutcome.FAILURE,
                        USER_ID,
                        "user@example.com",
                        CLIENT,
                        Map.of("reason", "probe")))
                .doesNotThrowAnyException();

        assertThat(output).contains("Unable to persist audit event TEST_EVENT");
        assertThat(output).contains("correlationId=corr-audit-1");
    }

    @Test
    void deferredWriterFailureIsLoggedAndDoesNotPropagate(CapturedOutput output) {
        beginTransaction();
        doThrow(new IllegalStateException("audit database down"))
                .when(writer)
                .write(any(), any(), any(), any(), any(), any(), any(), any());

        service.record(EVENT, AuditOutcome.SUCCESS, USER_ID, "user@example.com", CLIENT, Map.of());

        assertThatCode(() -> commitSynchronizations()).doesNotThrowAnyException();
        assertThat(output).contains("Unable to persist audit event TEST_EVENT");
    }

    @Test
    void failureEventIsNotDeferredWhenNoTransactionIsActive() {
        service.record(EVENT, AuditOutcome.FAILURE, USER_ID, null, null, null);

        verify(writer).write(EVENT, AuditOutcome.FAILURE, USER_ID, null, null, null, null, Map.of());
        verify(writer, never()).write(
                eq(EVENT), eq(AuditOutcome.SUCCESS), any(), any(), any(), any(), any(), any());
    }

    private static void beginTransaction() {
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);
    }

    private static void commitSynchronizations() {
        TransactionSynchronizationManager.getSynchronizations()
                .forEach(TransactionSynchronization::afterCommit);
    }

    private static void rollbackSynchronizations() {
        TransactionSynchronizationManager.getSynchronizations().forEach(synchronization ->
                synchronization.afterCompletion(TransactionSynchronization.STATUS_ROLLED_BACK));
    }
}
