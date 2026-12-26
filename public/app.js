(function () {
  "use strict";

  const alertBox = document.getElementById("alert-box");
  const alertTitle = document.getElementById("alert-title");
  const alertMessage = document.getElementById("alert-message");
  const alertClose = document.getElementById("alert-close");

  const loadingView = document.getElementById("loading-view");
  const loggedOutView = document.getElementById("logged-out-view");
  const loggedInView = document.getElementById("logged-in-view");

  const avatarWrap = document.getElementById("avatar-wrap");
  const avatarFallback = document.getElementById("avatar-fallback");
  const userDisplayName = document.getElementById("user-display-name");
  const userUsername = document.getElementById("user-username");
  const userSub = document.getElementById("user-sub");
  const sessionScopes = document.getElementById("session-scopes");
  const sessionExpires = document.getElementById("session-expires");
  const tokenExpires = document.getElementById("token-expires");
  const sessionNote = document.getElementById("session-note");

  const refreshProfileBtn = document.getElementById("refresh-profile-btn");
  const refreshTokenBtn = document.getElementById("refresh-token-btn");
  const logoutLocalBtn = document.getElementById("logout-local-btn");
  const logoutRevokeBtn = document.getElementById("logout-revoke-btn");
  const loginBtn = document.getElementById("login-btn");
  const loadSocialBtn = document.getElementById("load-social-btn");
  const socialStatus = document.getElementById("social-status");
  const socialList = document.getElementById("social-list");

  const ERROR_FALLBACKS = {
    access_denied: "Autorização negada no Roblox. Nenhum dado foi acessado.",
    invalid_state: "Falha na verificação de segurança (state inválido ou expirado). Tente entrar novamente.",
    missing_attempt: "Tentativa de login não encontrada ou expirada. Tente novamente.",
    missing_code: "Código de autorização ausente no retorno do Roblox.",
    invalid_grant: "O código de autorização expirou, já foi utilizado ou falhou no PKCE.",
    redirect_uri_mismatch: "Redirect URI divergente do cadastrado no Creator Dashboard.",
    insufficient_scope: "Escopos insuficientes para acessar o perfil.",
    unauthorized_client: "Cliente OAuth não autorizado. Verifique as credenciais no .env.",
    invalid_id_token: "O ID token não passou na validação OpenID Connect.",
    invalid_nonce: "O nonce do ID token não corresponde à tentativa atual.",
    jwks_fetch_failed: "Não foi possível obter as chaves públicas do Roblox.",
    userinfo_failed: "Falha ao consultar o perfil do usuário no Roblox.",
    network_error: "Falha de comunicação com os endpoints do Roblox.",
    token_exchange_failed: "Não foi possível concluir a troca do código por tokens.",
    internal_error: "Ocorreu um erro interno inesperado.",
  };

  const card = document.querySelector(".card");

  function showView(name) {
    loadingView.classList.toggle("hidden", name !== "loading");
    loggedOutView.classList.toggle("hidden", name !== "logged-out");
    loggedInView.classList.toggle("hidden", name !== "logged-in");
    if (card) {
      card.setAttribute("aria-busy", name === "loading" ? "true" : "false");
    }
  }

  function showError(title, message) {
    alertTitle.textContent = title;
    alertMessage.textContent = message;
    alertBox.classList.remove("hidden");
  }

  function clearError() {
    alertBox.classList.add("hidden");
  }

  function showNotice(message) {
    sessionNote.textContent = message;
    sessionNote.classList.remove("hidden");
  }

  function clearNotice() {
    sessionNote.classList.add("hidden");
    sessionNote.textContent = "";
  }

  function formatDuration(seconds) {
    if (typeof seconds !== "number" || !Number.isFinite(seconds)) {
      return "—";
    }
    const clamped = Math.max(0, Math.floor(seconds));
    if (clamped === 0) {
      return "expirado";
    }
    const mins = Math.floor(clamped / 60);
    const secs = clamped % 60;
    if (mins >= 60) {
      const hrs = Math.floor(mins / 60);
      const remMins = mins % 60;
      return `${hrs}h ${remMins}min`;
    }
    if (mins > 0) {
      return `${mins}min ${secs}s`;
    }
    return `${secs}s`;
  }

  function setBusy(busy) {
    refreshProfileBtn.disabled = busy;
    refreshTokenBtn.disabled = busy;
    logoutLocalBtn.disabled = busy;
    logoutRevokeBtn.disabled = busy;
    if (loadSocialBtn) loadSocialBtn.disabled = busy;
    if (card) {
      card.setAttribute("aria-busy", busy ? "true" : "false");
    }
  }

  function resetSocialView() {
    if (socialStatus) {
      socialStatus.textContent = "";
      socialStatus.classList.add("hidden");
    }
    if (socialList) {
      socialList.innerHTML = "";
      socialList.classList.add("hidden");
    }
  }

  async function loadSocial() {
    clearError();
    clearNotice();
    resetSocialView();
    if (socialStatus) {
      socialStatus.textContent = "Consultando redes sociais...";
      socialStatus.classList.remove("hidden");
    }
    if (loadSocialBtn) loadSocialBtn.disabled = true;

    try {
      const response = await fetch("/api/social", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
      });
      const data = await readJsonSafe(response);
      if (!response.ok) {
        if (socialStatus) {
          socialStatus.textContent = (data && data.message) || "Não foi possível consultar redes sociais.";
        }
        return;
      }

      const items = data && Array.isArray(data.profiles) ? data.profiles : [];
      if (items.length === 0) {
        if (socialStatus) {
          const vis = data && data.visibility ? ` (visibilidade: ${data.visibility})` : "";
          socialStatus.textContent =
            ((data && data.message) || "Nenhuma rede social vinculada.") + vis;
        }
        return;
      }

      if (socialStatus) {
        const vis = data && data.visibility ? ` · visibilidade: ${data.visibility}` : "";
        socialStatus.textContent = `${items.length} rede(s) encontrada(s)${vis}`;
      }
      if (socialList) {
        for (const entry of items) {
          const li = document.createElement("li");
          li.className = "ledger-row";
          const label = document.createElement("span");
          label.className = "extra-label";
          label.textContent = entry.network;
          const value = document.createElement("span");
          value.className = "extra-value";
          value.textContent = entry.handle;
          li.appendChild(label);
          li.appendChild(value);
          socialList.appendChild(li);
        }
        socialList.classList.remove("hidden");
      }
    } catch (_err) {
      if (socialStatus) {
        socialStatus.textContent = "Falha de conexão ao buscar redes sociais.";
      }
    } finally {
      if (loadSocialBtn) loadSocialBtn.disabled = false;
    }
  }

  function renderAvatar(pictureUrl, label) {
    const initial = (label && label.trim().charAt(0).toUpperCase()) || "R";
    avatarFallback.textContent = initial;
    avatarFallback.classList.remove("hidden");

    const existing = avatarWrap.querySelector("img.avatar");
    if (existing) {
      existing.remove();
    }

    if (!pictureUrl) {
      return;
    }

    const img = document.createElement("img");
    img.className = "avatar hidden";
    img.alt = label ? `Avatar de ${label}` : "Avatar do usuário Roblox";
    img.onload = function () {
      img.classList.remove("hidden");
      avatarFallback.classList.add("hidden");
    };
    img.onerror = function () {
      img.remove();
      avatarFallback.classList.remove("hidden");
    };
    img.src = pictureUrl;
    avatarWrap.insertBefore(img, avatarFallback);
  }

  function renderSession(data) {
    const profile = data.profile || {};
    const displayName = profile.display_name || profile.username || `Usuário ${profile.sub || ""}`;
    const username = profile.username ? `@${profile.username}` : "Username não disponível";

    userDisplayName.textContent = displayName;
    userUsername.textContent = username;
    userSub.textContent = profile.sub || "—";
    sessionScopes.textContent = data.scope || "openid";
    sessionExpires.textContent = formatDuration(data.session_expires_in);
    tokenExpires.textContent = formatDuration(data.access_token_expires_in);

    renderAvatar(profile.picture || null, displayName);
    showView("logged-in");
  }

  async function readJsonSafe(response) {
    try {
      return await response.json();
    } catch (_err) {
      return null;
    }
  }

  async function loadSession() {
    showView("loading");
    try {
      const response = await fetch("/api/session", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
      });
      const data = await readJsonSafe(response);

      if (!response.ok || !data || !data.authenticated) {
        showView("logged-out");
        return;
      }
      renderSession(data);
    } catch (_err) {
      showError("Erro de conexão", "Não foi possível consultar o servidor local.");
      showView("logged-out");
    }
  }

  async function refreshProfile() {
    clearError();
    clearNotice();
    setBusy(true);
    try {
      const response = await fetch("/api/userinfo", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
      });
      const data = await readJsonSafe(response);
      if (!response.ok) {
        showError("Falha ao atualizar perfil", (data && data.message) || "Não foi possível consultar o perfil.");
        if (response.status === 401) {
          showView("logged-out");
        }
        return;
      }
      showNotice("Perfil atualizado diretamente do endpoint /oauth/v1/userinfo.");
      await loadSession();
    } catch (_err) {
      showError("Erro de conexão", "Falha ao se comunicar com o servidor local.");
    } finally {
      setBusy(false);
    }
  }

  async function refreshToken() {
    clearError();
    clearNotice();
    setBusy(true);
    try {
      const response = await fetch("/api/token/refresh", {
        method: "POST",
        credentials: "same-origin",
      });
      const data = await readJsonSafe(response);
      if (!response.ok) {
        showError("Falha ao renovar token", (data && data.message) || "Não foi possível renovar o access token.");
        if (response.status === 401) {
          showView("logged-out");
        }
        return;
      }
      const rotatedText = data && data.rotated_refresh_token ? " (refresh token rotacionado)" : "";
      showNotice(`Access token renovado com sucesso no backend${rotatedText}.`);
      await loadSession();
    } catch (_err) {
      showError("Erro de conexão", "Falha ao se comunicar com o servidor local.");
    } finally {
      setBusy(false);
    }
  }

  async function logout(revoke) {
    clearError();
    clearNotice();
    setBusy(true);
    try {
      const response = await fetch(`/auth/logout?revoke=${revoke ? "true" : "false"}`, {
        method: "POST",
        credentials: "same-origin",
      });
      const data = await readJsonSafe(response);
      if (data && data.warning) {
        showError("Aviso ao sair", data.warning);
      } else if (revoke && data && data.revoked) {
        showNotice("Sessão local encerrada e tokens revogados no Roblox.");
      }
      showView("logged-out");
    } catch (_err) {
      showError("Erro de conexão", "Não foi possível encerrar a sessão.");
    } finally {
      setBusy(false);
    }
  }

  function handleUrlFeedback() {
    const params = new URLSearchParams(window.location.search);
    const errCode = params.get("error");
    if (errCode) {
      const customMsg = params.get("message");
      const message = customMsg || ERROR_FALLBACKS[errCode] || ERROR_FALLBACKS.internal_error;
      showError("Falha na autenticação", message);
      // Limpa os parâmetros de erro da URL para não reaparecerem no reload
      window.history.replaceState({}, document.title, window.location.pathname);
    }
  }

  alertClose.addEventListener("click", clearError);
  refreshProfileBtn.addEventListener("click", refreshProfile);
  refreshTokenBtn.addEventListener("click", refreshToken);
  logoutLocalBtn.addEventListener("click", function () {
    logout(false);
  });
  logoutRevokeBtn.addEventListener("click", function () {
    logout(true);
  });
  loginBtn.addEventListener("click", function () {
    clearError();
    showView("loading");
  });
  if (loadSocialBtn) {
    loadSocialBtn.addEventListener("click", loadSocial);
  }

  handleUrlFeedback();
  loadSession();
})();
