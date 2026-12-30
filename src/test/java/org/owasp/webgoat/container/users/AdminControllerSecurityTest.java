/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.WebGoat;
import org.owasp.webgoat.container.i18n.Language;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Negative security tests for {@code GET /service/admin/users/{username}}.
 *
 * <p>Verifies four controls with the real Spring Security filter chain enabled:
 *
 * <ul>
 *   <li>Authorization: regular user without {@code WEBGOAT_ADMIN} gets 403 Forbidden
 *   <li>Authentication: unauthenticated AJAX request gets 401 Unauthorized
 *   <li>Input validation: invalid or malicious usernames get 400 Bad Request
 *   <li>Error handling: unexpected internal errors return 500 without leaking details
 * </ul>
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK, classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminControllerSecurityTest {

  private static final String ADMIN_USER_DETAIL_URL = "/service/admin/users/{username}";

  private MockMvc mockMvc;

  @Autowired private WebApplicationContext context;
  @MockitoBean private UserService userService;
  @MockitoBean private Language language;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  @BeforeEach
  void setUp() {
    this.mockMvc =
        MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
  }

  /** Autorización: un usuario sin autoridad WEBGOAT_ADMIN no puede consultar el detalle. */
  @Test
  @WithMockUser(username = "webgoat-user", authorities = WebGoatUser.ROLE_USER)
  void usuarioNormalNoPuedeConsultarDetalleDeOtroUsuario() throws Exception {
    mockMvc
        .perform(get(ADMIN_USER_DETAIL_URL, "testuser"))
        .andExpect(status().isForbidden());
  }

  /** Autenticación: una petición AJAX sin sesión autenticada es rechazada con 401. */
  @Test
  void peticionSinAutenticacionEsRechazada() throws Exception {
    mockMvc
        .perform(
            get(ADMIN_USER_DETAIL_URL, "testuser")
                .header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());
  }

  /** Validación de entradas: usuarios con payloads o formato inválido son rechazados con 400. */
  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "<img src=x onerror=alert(1)>",
        "12",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "AdminUser"
      })
  @WithMockUser(username = "webgoat-admin", authorities = WebGoatUser.ROLE_ADMIN)
  void usernameInvalidoEsRechazado(String username) throws Exception {
    mockMvc
        .perform(get(ADMIN_USER_DETAIL_URL, username))
        .andExpect(status().isBadRequest());
  }

  /** Manejo de errores: un fallo interno devuelve 500 sin exponer clase ni mensaje. */
  @Test
  @WithMockUser(username = "webgoat-admin", authorities = WebGoatUser.ROLE_ADMIN)
  void errorInternoNoExponeDetalles() throws Exception {
    when(userService.getAllUsers()).thenThrow(new IllegalStateException("fallo en BD"));

    mockMvc
        .perform(get(ADMIN_USER_DETAIL_URL, "testuser"))
        .andExpect(status().isInternalServerError())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("fallo en BD"))));
  }
}
