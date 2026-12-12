package io.mersel.dss.verify.api.services.certificate;

import eu.europa.esig.dss.model.x509.CertificateToken;
import io.mersel.dss.verify.api.exceptions.CertificateException;
import io.mersel.dss.verify.api.metrics.VerificationMetrics;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * Boş güven deposunun yeniden yüklenmesi, yenileme metriğinin sonucu doğru yazması ve
 * listeden çıkan köklerin güvenilir kaynaktan düşmesi.
 */
class KamusmRootCertificateServiceTest {

    TrustedRootCertificateResolver resolver;
    VerificationMetrics metrics;
    KamusmRootCertificateService service;

    @BeforeEach
    void setup() {
        resolver = mock(TrustedRootCertificateResolver.class);
        metrics = mock(VerificationMetrics.class);
        service = new KamusmRootCertificateService("kamusm-online", resolver, resolver, resolver);
        ReflectionTestUtils.setField(service, "verificationMetrics", metrics);
    }

    @Test
    void emptyStoreIsReloaded() {
        when(resolver.getTrustedRoots()).thenReturn(Collections.emptyList());

        service.retryWhileEmpty();

        verify(resolver).refreshTrustedRoots();
    }

    @Test
    void filledStoreIsLeftAlone() throws Exception {
        X509Certificate root = RequestTrustFactoryTest.certificate("Dolu").getCertificate();
        when(resolver.getTrustedRoots()).thenReturn(Collections.singletonList(root));

        service.retryWhileEmpty();

        verify(resolver, never()).refreshTrustedRoots();
    }

    @Test
    void retryKeepsRunningWhenResolverThrows() {
        // Offline / klasör resolver'ları ilk yükleme hatasında fırlatır; zamanlanmış görev düşmemeli.
        when(resolver.getTrustedRoots()).thenReturn(Collections.emptyList());
        when(resolver.refreshTrustedRoots()).thenThrow(new CertificateException("yuklenemedi", null));

        assertDoesNotThrow(() -> service.retryWhileEmpty());
        verify(metrics).recordTrustedRootRefresh(false, -1);
    }

    @Test
    void failedRefreshIsRecordedAsFailure() {
        // Online resolver hatayı yutar ve önceki listeyi korur; eskiden bu "success" yazılıyordu.
        when(resolver.refreshTrustedRoots()).thenReturn(false);

        service.refreshTrustedRoots();

        verify(metrics).recordTrustedRootRefresh(false, -1);
        verify(metrics, never()).recordTrustedRootRefresh(eq(true), anyInt());
    }

    @Test
    void successfulRefreshRecordsCertificateCount() throws Exception {
        X509Certificate root = RequestTrustFactoryTest.certificate("Basarili").getCertificate();
        when(resolver.refreshTrustedRoots()).thenReturn(true);
        when(resolver.getTrustedRoots()).thenReturn(Collections.singletonList(root));

        service.refreshTrustedRoots();

        verify(metrics).recordTrustedRootRefresh(true, 1);
    }

    @Test
    void onlineResolverReportsLoadAndKeepsPreviousListOnFailure(@TempDir Path dir) throws Exception {
        CertificateToken token = RequestTrustFactoryTest.certificate("Depo");
        Path xml = dir.resolve("SertifikaDeposu.xml");
        Files.write(xml, ("<depo><koksertifika><mValue>"
                + Base64.getMimeEncoder().encodeToString(token.getEncoded())
                + "</mValue></koksertifika></depo>").getBytes(StandardCharsets.UTF_8));
        KamuSMXmlDepoOnlineResolver online = new KamuSMXmlDepoOnlineResolver(
                new RestTemplateBuilder(), new DefaultResourceLoader(), xml.toUri().toString());

        assertTrue(online.refreshTrustedRoots());
        assertEquals(1, online.getTrustedRoots().size());

        Files.delete(xml);

        assertFalse(online.refreshTrustedRoots());
        assertEquals(1, online.getTrustedRoots().size(), "önceki liste korunmalı");
    }

    @Test
    void onlineResolverReportsFailureWhenNothingLoaded() {
        KamuSMXmlDepoOnlineResolver online = new KamuSMXmlDepoOnlineResolver(
                new RestTemplateBuilder(), new DefaultResourceLoader(), "file:/yok/SertifikaDeposu.xml");

        assertFalse(online.refreshTrustedRoots());
        assertTrue(online.getTrustedRoots().isEmpty());
    }

    @Test
    void rootRemovedFromRepositoryIsNoLongerTrusted(@TempDir Path dir) throws Exception {
        CertificateToken kept = RequestTrustFactoryTest.certificate("Kalan");
        CertificateToken removed = RequestTrustFactoryTest.certificate("Cikarilan");
        CertificateToken runtime = RequestTrustFactoryTest.certificate("Elle");
        Path xml = dir.resolve("SertifikaDeposu.xml");
        writeDepot(xml, kept, removed);
        KamuSMXmlDepoOnlineResolver online = new KamuSMXmlDepoOnlineResolver(
                new RestTemplateBuilder(), new DefaultResourceLoader(), xml.toUri().toString());

        assertTrue(online.refreshTrustedRoots());
        online.addTrustedCertificate(runtime);
        assertTrue(online.isTrusted(removed));

        writeDepot(xml, kept);
        assertTrue(online.refreshTrustedRoots());

        assertFalse(online.isTrusted(removed), "listeden çıkan kök güvenilir kalmamalı");
        assertTrue(online.isTrusted(kept));
        assertTrue(online.isTrusted(runtime), "çalışma anında eklenen sertifika korunmalı");
        assertEquals(2, online.getTrustedCertificateSource().getCertificates().size());
    }

    @Test
    void failedRefreshKeepsTrustedSource(@TempDir Path dir) throws Exception {
        CertificateToken root = RequestTrustFactoryTest.certificate("Korunan");
        Path xml = dir.resolve("SertifikaDeposu.xml");
        writeDepot(xml, root);
        KamuSMXmlDepoOnlineResolver online = new KamuSMXmlDepoOnlineResolver(
                new RestTemplateBuilder(), new DefaultResourceLoader(), xml.toUri().toString());
        assertTrue(online.refreshTrustedRoots());

        Files.delete(xml);

        assertFalse(online.refreshTrustedRoots());
        assertTrue(online.isTrusted(root), "indirme başarısızsa önceki kaynak korunmalı");
    }

    @Test
    void certificateRemovedFromFolderIsNoLongerTrusted(@TempDir Path dir) throws Exception {
        CertificateToken kept = RequestTrustFactoryTest.certificate("KlasordeKalan");
        CertificateToken removed = RequestTrustFactoryTest.certificate("KlasordenCikan");
        Files.write(dir.resolve("kalan.crt"), kept.getEncoded());
        Path removedFile = dir.resolve("cikan.crt");
        Files.write(removedFile, removed.getEncoded());
        CertificateFolderResolver folder = new CertificateFolderResolver(new DefaultResourceLoader(), dir.toString());

        assertTrue(folder.refreshTrustedRoots());
        assertTrue(folder.isTrusted(removed));

        Files.delete(removedFile);
        assertTrue(folder.refreshTrustedRoots());

        assertFalse(folder.isTrusted(removed), "klasörden silinen sertifika güvenilir kalmamalı");
        assertTrue(folder.isTrusted(kept));
    }

    private static void writeDepot(Path xml, CertificateToken... roots) throws Exception {
        StringBuilder body = new StringBuilder("<depo>");
        for (CertificateToken root : roots) {
            body.append("<koksertifika><mValue>")
                    .append(Base64.getMimeEncoder().encodeToString(root.getEncoded()))
                    .append("</mValue></koksertifika>");
        }
        Files.write(xml, body.append("</depo>").toString().getBytes(StandardCharsets.UTF_8));
    }
}
