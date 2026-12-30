package com.example.demo.filter;


import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.example.demo.service.JwtService;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.SignatureException;

import java.io.IOException;

@Component
public class JwtAuthFilter extends OncePerRequestFilter {
	
	private static final Logger logger = LogManager.getLogger(JwtAuthFilter.class);

    private final JwtService jwtService;
    private final UserDetailsService userDetailsService;

    public JwtAuthFilter(JwtService jwtService, UserDetailsService userDetailsService) {
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        String jwt = authHeader.substring(7);

        try {
            String username = jwtService.extractUsername(jwt);
            logger.info("Received username : "+ username);

            if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                UserDetails userDetails = userDetailsService.loadUserByUsername(username);

                if (jwtService.isTokenValid(jwt, userDetails)) {
                    UsernamePasswordAuthenticationToken authToken =
                            new UsernamePasswordAuthenticationToken(
                                    userDetails,
                                    null,
                                    userDetails.getAuthorities()
                            );
                    authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                    SecurityContextHolder.getContext().setAuthentication(authToken);
                } else {
                    logger.warn("JWT validation failed for user: {}", username);
                    sendUnauthorizedResponse(response, "Invalid JWT token");
                    return;
                }
            }

            filterChain.doFilter(request, response);

        } catch (ExpiredJwtException ex) {
            logger.warn("JWT token expired for request [{}]: {}", request.getRequestURI(), ex.getMessage());
            sendUnauthorizedResponse(response, "JWT token has expired");
        } catch (SignatureException ex) {
            logger.error("Invalid JWT signature for request [{}]: {}", request.getRequestURI(), ex.getMessage());
            sendUnauthorizedResponse(response, "Invalid JWT signature");
        } catch (MalformedJwtException ex) {
            logger.warn("Malformed JWT token for request [{}]: {}", request.getRequestURI(), ex.getMessage());
            sendUnauthorizedResponse(response, "Malformed JWT token");
        } catch (UnsupportedJwtException ex) {
            logger.warn("Unsupported JWT token for request [{}]: {}", request.getRequestURI(), ex.getMessage());
            sendUnauthorizedResponse(response, "Unsupported JWT token");
        } catch (IllegalArgumentException ex) {
            logger.warn("Empty or null JWT claims for request [{}]: {}", request.getRequestURI(), ex.getMessage());
            sendUnauthorizedResponse(response, "JWT token is empty or invalid");
        } catch (UsernameNotFoundException ex) {
            logger.warn("User from JWT not found in database for request [{}]: {}", request.getRequestURI(), ex.getMessage());
            sendUnauthorizedResponse(response, "User associated with token no longer exists");
        } catch (JwtException ex) {
            logger.error("JWT processing error for request [{}]: {}", request.getRequestURI(), ex.getMessage());
            sendUnauthorizedResponse(response, "JWT authentication failed");
        }
    }

    private void sendUnauthorizedResponse(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write("{\"status\": 401, \"error\": \"Unauthorized\", \"message\": \"" + message + "\"}");
    }
}
